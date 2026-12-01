"""Build a private archive from the authenticated account's service exports."""

import json
from collections.abc import Iterator
from io import BytesIO
from pathlib import PurePosixPath
from typing import Protocol
from zipfile import ZIP_DEFLATED, ZipFile

from pydantic import BaseModel, ConfigDict, SecretStr

from careeros_identity.application.authentication import AccountContext

EXPORT_SCOPE = "account:export"
MAX_EXPORT_BYTES = 128 * 1024 * 1024
MAX_EXPORT_FILES = 20_000


class ExportUnavailable(Exception):
    """A contributing service could not provide a complete export."""


class ExportDenied(Exception):
    """The requester does not have the account export grant."""


class ExportTooLarge(Exception):
    """The synchronous archive exceeds the export resource budget."""


class ExportEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str
    content: bytes


class AccountExportSource(Protocol):
    def entries(self, bearer: SecretStr, correlation_id: str) -> Iterator[ExportEntry]: ...


class ExportAccount:
    def __init__(self, source: AccountExportSource | None) -> None:
        self._source = source

    def execute(self, actor: AccountContext, bearer: SecretStr, correlation_id: str) -> bytes:
        if EXPORT_SCOPE not in actor.scopes:
            raise ExportDenied
        if self._source is None:
            raise ExportUnavailable
        used = 0
        paths = {"account.json"}
        with BytesIO() as data:
            with ZipFile(data, mode="w", compression=ZIP_DEFLATED) as archive:
                archive.writestr(
                    "account.json",
                    json.dumps(
                        {
                            "formatVersion": 1,
                            "accountId": str(actor.account_id),
                            "tenantId": str(actor.tenant_id),
                        },
                        indent=2,
                    ),
                )
                for entry in self._source.entries(bearer, correlation_id):
                    path = PurePosixPath(entry.path)
                    if (
                        entry.path in paths
                        or path.is_absolute()
                        or ".." in path.parts
                        or "\\" in entry.path
                    ):
                        raise ExportUnavailable
                    used += len(entry.content)
                    if used > MAX_EXPORT_BYTES or len(paths) >= MAX_EXPORT_FILES:
                        raise ExportTooLarge
                    paths.add(entry.path)
                    archive.writestr(entry.path, entry.content)
            return data.getvalue()
