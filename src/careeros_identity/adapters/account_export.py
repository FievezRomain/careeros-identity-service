"""Collect versioned owner-scoped HTTP exports from trusted service endpoints."""

import json
import logging
from collections.abc import Iterator
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from time import monotonic
from typing import Literal
from urllib.parse import urlencode
from uuid import UUID

from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    SecretStr,
    TypeAdapter,
    ValidationError,
    field_validator,
)

from careeros_identity.application.account_export import (
    MAX_EXPORT_BYTES,
    ExportEntry,
    ExportTooLarge,
    ExportUnavailable,
)

_PAGE_LIMIT = 500
_JSON = "application/json"
_JSON_OBJECT = TypeAdapter(dict[str, JsonValue])
_LOGGER = logging.getLogger("careeros.identity.export")


class ExportEndpoints(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    profile: AnyHttpUrl
    job: AnyHttpUrl
    resume: AnyHttpUrl
    application: AnyHttpUrl
    communication: AnyHttpUrl

    @field_validator("*")
    @classmethod
    def require_trusted_base(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        if (
            value.username
            or value.password
            or value.query
            or value.fragment
            or (value.scheme != "https" and value.host not in ("localhost", "127.0.0.1", "[::1]"))
        ):
            raise ValueError("use an HTTPS service URL or a local loopback URL")
        return value


class CursorInfo(BaseModel):
    next_cursor: UUID | None = Field(alias="nextCursor")


class ApplicationRecord(BaseModel):
    application_id: UUID = Field(alias="applicationId")


class CursorPage(BaseModel):
    items: tuple[ApplicationRecord, ...]
    page: CursorInfo


class RelatedPage(BaseModel):
    page: CursorInfo


class JobPage(BaseModel):
    next_after: UUID | None = Field(alias="nextAfter")


class ResumeCursor(BaseModel):
    resume_id: UUID = Field(alias="resumeId")
    version: int = Field(ge=1)


class MessageCursor(BaseModel):
    draft_id: UUID = Field(alias="draftId")
    version: int = Field(ge=1)


class MessagePage(BaseModel):
    next_after: MessageCursor | None = Field(alias="nextAfter")


class Artifact(BaseModel):
    format: Literal["pdf", "docx"]
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    byte_size: int = Field(alias="byteSize", ge=1)


class ResumeVersion(BaseModel):
    resume_id: UUID = Field(alias="resumeId")
    version: int = Field(ge=1)
    artifacts: tuple[Artifact, ...]


class ResumePage(BaseModel):
    items: tuple[ResumeVersion, ...]
    next_after: ResumeCursor | None = Field(alias="nextAfter")


class ExportFiles:
    def __init__(self, bearer: SecretStr, correlation_id: str) -> None:
        self._headers = {
            "Authorization": f"Bearer {bearer.get_secret_value()}",
            "X-Correlation-ID": correlation_id,
        }
        self._remaining = MAX_EXPORT_BYTES
        self._deadline = monotonic() + 90
        self._correlation_id = correlation_id

    def report_failure(self, operation: str, reason: str) -> None:
        _LOGGER.warning(
            json.dumps(
                {
                    "event": "account_export_source_unavailable",
                    "correlation_id": self._correlation_id,
                    "operation": operation,
                    "reason": reason,
                },
                separators=(",", ":"),
            )
        )

    def get(self, endpoint: AnyHttpUrl, path: str, accept: str = _JSON) -> bytes:
        connection = HTTPSConnection if endpoint.scheme == "https" else HTTPConnection
        host = (endpoint.host or "").strip("[]")
        base = (endpoint.path or "").rstrip("/")
        operation = path.partition("?")[0].split("/")[2]
        remaining_time = self._deadline - monotonic()
        if remaining_time <= 0:
            raise ExportUnavailable
        try:
            with closing(
                connection(host, endpoint.port, timeout=min(10, remaining_time))
            ) as client:
                client.request("GET", base + path, headers={**self._headers, "Accept": accept})
                with client.getresponse() as response:
                    content_type = response.headers.get_content_type()
                    if response.status != 200 or content_type != accept:
                        reason = f"http_{response.status}" if response.status != 200 else "type"
                        self.report_failure(operation, reason)
                        raise ExportUnavailable
                    expected_size = response.length
                    content = response.read(self._remaining + 1)
        except (HTTPException, OSError, ValueError):
            self.report_failure(operation, "transport")
            raise ExportUnavailable from None
        if len(content) > self._remaining:
            raise ExportTooLarge
        if expected_size is not None and len(content) != expected_size:
            self.report_failure(operation, "length")
            raise ExportUnavailable
        if accept == _JSON:
            _JSON_OBJECT.validate_json(content)
        self._remaining -= len(content)
        return content


def _query(path: str, **params: str | int) -> str:
    return f"{path}?{urlencode(params)}"


class HttpAccountExport:
    def __init__(self, urls: ExportEndpoints) -> None:
        self._urls = urls

    def entries(self, bearer: SecretStr, correlation_id: str) -> Iterator[ExportEntry]:
        files = ExportFiles(bearer, correlation_id)
        try:
            yield ExportEntry(
                path="profile.json", content=files.get(self._urls.profile, "/v1/profile/export")
            )
            yield from self._jobs(files)
            yield from self._resumes(files)
            yield from self._applications(files)
            yield from self._communication(files)
        except ValidationError as error:
            files.report_failure("response_validation", error.title)
            raise ExportUnavailable from None

    def _jobs(self, files: ExportFiles) -> Iterator[ExportEntry]:
        path = "/v1/jobs/export"
        after = None
        for number in range(1, _PAGE_LIMIT + 1):
            route = path if after is None else _query(path, after=str(after))
            content = files.get(self._urls.job, route)
            yield ExportEntry(path=f"jobs/page-{number}.json", content=content)
            next_after = JobPage.model_validate_json(content).next_after
            if next_after is None:
                return
            if after is not None and next_after <= after:
                raise ExportUnavailable
            after = next_after
        raise ExportTooLarge

    def _resumes(self, files: ExportFiles) -> Iterator[ExportEntry]:
        path = "/v1/resumes/export"
        after = None
        for number in range(1, _PAGE_LIMIT + 1):
            route = (
                path
                if after is None
                else _query(path, afterResumeId=str(after.resume_id), afterVersion=after.version)
            )
            content = files.get(self._urls.resume, route)
            page = ResumePage.model_validate_json(content)
            yield ExportEntry(path=f"resumes/page-{number}.json", content=content)
            for record in page.items:
                for artifact in record.artifacts:
                    yield self._artifact(files, record, artifact)
            if page.next_after is None:
                return
            if after == page.next_after:
                raise ExportUnavailable
            after = page.next_after
        raise ExportTooLarge

    def _artifact(
        self, files: ExportFiles, version: ResumeVersion, artifact: Artifact
    ) -> ExportEntry:
        folder = f"resumes/{version.resume_id}/{version.version}"
        route = f"/v1/resumes/{version.resume_id}/versions/{version.version}"
        media_type = (
            "application/pdf"
            if artifact.format == "pdf"
            else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        )
        content = files.get(self._urls.resume, f"{route}/artifacts/{artifact.format}", media_type)
        if len(content) != artifact.byte_size or sha256(content).hexdigest() != artifact.sha256:
            raise ExportUnavailable
        return ExportEntry(path=f"{folder}/resume.{artifact.format}", content=content)

    def _cursor_pages(
        self, files: ExportFiles, url: AnyHttpUrl, path: str, *, nested_cursor: bool
    ) -> Iterator[tuple[int, bytes]]:
        cursor = None
        seen: set[UUID] = set()
        for number in range(1, _PAGE_LIMIT + 1):
            route = (
                _query(path, cursor=str(cursor), pageSize=100)
                if cursor
                else _query(path, pageSize=100)
            )
            content = files.get(url, route)
            yield number, content
            cursor_info = (
                RelatedPage.model_validate_json(content).page
                if nested_cursor
                else CursorInfo.model_validate_json(content)
            )
            cursor = cursor_info.next_cursor
            if cursor is None:
                return
            if cursor in seen:
                raise ExportUnavailable
            seen.add(cursor)
        raise ExportTooLarge

    def _applications(self, files: ExportFiles) -> Iterator[ExportEntry]:
        path = "/v1/applications"
        for number, content in self._cursor_pages(
            files, self._urls.application, path, nested_cursor=True
        ):
            page = CursorPage.model_validate_json(content)
            yield ExportEntry(path=f"applications/page-{number}.json", content=content)
            for application in page.items:
                for related in ("approvals", "history"):
                    folder = f"applications/{application.application_id}/{related}"
                    for child_number, data in self._cursor_pages(
                        files, self._urls.application, f"/v1/{folder}", nested_cursor=True
                    ):
                        yield ExportEntry(path=f"{folder}/page-{child_number}.json", content=data)

    def _communication(self, files: ExportFiles) -> Iterator[ExportEntry]:
        for filename, route in (
            ("preferences", "/v1/notification-preferences"),
            ("telegram", "/v1/telegram-link"),
        ):
            yield ExportEntry(
                path=f"communication/{filename}.json",
                content=files.get(self._urls.communication, route),
            )
        for number, content in self._cursor_pages(
            files, self._urls.communication, "/v1/notifications", nested_cursor=False
        ):
            yield ExportEntry(path=f"communication/notifications-{number}.json", content=content)
        path = "/v1/message-drafts/export"
        after = None
        for number in range(1, _PAGE_LIMIT + 1):
            route = (
                path
                if after is None
                else _query(path, afterDraftId=str(after.draft_id), afterVersion=after.version)
            )
            content = files.get(self._urls.communication, route)
            yield ExportEntry(path=f"communication/messages-{number}.json", content=content)
            next_after = MessagePage.model_validate_json(content).next_after
            if next_after is None:
                return
            if after == next_after:
                raise ExportUnavailable
            after = next_after
        raise ExportTooLarge
