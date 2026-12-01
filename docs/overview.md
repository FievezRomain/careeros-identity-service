# CareerOS Identity Service â€” service overview

## Responsibility

Authentication, authorization, account lifecycle and tenant isolation.

## Data ownership

User identity, sessions, roles and authorization decisions.

## Interfaces

- Inputs: Authentication and account-management requests.
- Outputs: Short-lived identity claims and account lifecycle events.
- Dependencies: External identity providers only through configured adapters.

## Private account export

`GET /v1/account/export` requires `account:export` and returns a private ZIP
attachment for the authenticated account and tenant. Identity reads Profile,
Job, Resume, Application and Communication through their owned endpoints using
the caller's bearer token. Grant their documented read scopes to callers using
the archive. Archive entries include immutable opportunity versions, resume
manifests and verified PDF/DOCX bytes, application history and receipts, and
message versions and notification settings and history. The archive is
assembled in memory and expires with the request.

Set `ACCOUNT_EXPORT_ENDPOINTS` to an object with `profile`, `job`, `resume`,
`application` and `communication` service base URLs. HTTPS and local loopback
are supported. An incomplete contribution fails the export. An archive that
exceeds the 128 MiB source-data budget returns `413`.

## Contract rules

- APIs and events are versioned.
- Consumers must be idempotent where retries are possible.
- Correlation identifiers are propagated without logging sensitive payloads.
- Authorization and ownership are checked at the service boundary.

## Authorization decisions

The application layer owns the reusable tenant and ownership policy used by protected use cases. Tenant equality is a mandatory precondition for all resource access. User-owned resources additionally require the authenticated account to match the recorded owner; roles and scopes do not grant an implicit bypass. Adapters may translate typed denials into a stable external response, but they must not reveal tenant or owner identifiers.

## Non-goals

This service does not absorb responsibilities owned by another CareerOS service. Cross-service workflows are coordinated through explicit contracts rather than shared databases.

## Security and privacy

Persist the minimum data required, record provenance, define retention, redact logs and use synthetic examples in this public repository.
