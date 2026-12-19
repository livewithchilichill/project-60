# Browser Ports

Internal browser runtime ports. Dependencies point only to frozen `@lwcc/contracts`.
There is no fetch client, session store, framework, permission engine or proof issuer here.

## Admin CSRF v2

Import `createAdminCsrfProvider` and `AdminCsrfError` from
`@lwcc/browser-ports/admin-csrf-v2`. Exported types are
`AdminCsrfProviderOptions`, `AdminCsrfProvider`, `AdminContinuityContext`,
`AdminRequestAuthorization` and `AdminCsrfErrorCode`.

Inject the existing private Admin client's `request(path, init)` and optionally
a test `now(): number`. The client must allow exactly `GET /api/admin/csrf`
before this port is connected. A1 still rejects this endpoint; its whitelist
and production injection are authorized separately in A2.

`withToken(context, send)` captures operator continuity, reads a fresh CSRF DTO,
checks its identity and expiry, then invokes `send(authorization)` once.
Authorization contains immutable v2, Expected and CSRF headers, a combined
AbortSignal and `assertCurrent()`. Use it only inside the private domain
transport; never expose this callback or its headers to UI/Refine snapshots.
Call `assertCurrent()` immediately before transport dispatch, pass its signal,
and do not override the bound headers. The port also checks after completion.

`clear()` cancels all old calls and lets a subsequent context start normally.
Call it on operator epoch change or private workspace teardown. There is no
token cache or storage. As with all JavaScript, dropping references is not a
guarantee of physical memory zeroization.

Errors expose only `code`, `statusCode`, safe `requestId` or null, and
`writeMayHaveStarted`. Own codes are `invalid_context` (400), `session_changed`
(409), `identity_changed` (401), `invalid_response` (502), `csrf_expired` (403)
and `cancelled` (0). Known API status/code/requestId classification is projected
without its raw message, diagnosticMessage, cause, payload or headers. An
unrecognized transport error becomes `service_unavailable`.

When `writeMayHaveStarted` is true, cancellation/expiry/failure does not prove
that a server write rolled back. Retain the exact original command and key for
explicit confirmation; do not create a new key automatically. Password,
reference, challenge and actual moderation remain in the Admin domain transport.
