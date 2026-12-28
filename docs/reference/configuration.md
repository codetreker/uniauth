# Configuration and Operations

`uniauth serve` reads and validates deployment environment variables, then reserves
`UNIAUTH_LISTEN_ADDR` before initializing the service. With no command, `serve` is
selected. `uniauth help` prints usage.

If listener binding fails, the command does not open or migrate SQLite, update
pending bootstrap configuration, reconcile the Console App, or rotate its private
credential. A second command rejected at an occupied address leaves the running
instance's Console login and identity linking usable, even when the rejected
command supplies different configuration. If service initialization fails after
binding, the reservation is closed and the original error remains available.
The initialized service owns the listener through serving and shutdown. This
ordering protects listener-bind failures; it does not guarantee rollback of every
later initialization failure or permit separate instances to share one database.

## Environment

| Variable | Required or default | Meaning |
| --- | --- | --- |
| `UNIAUTH_PUBLIC_URL` | Required | External absolute origin, such as `https://auth.example`; no path other than `/`, query, fragment, or user information. |
| `UNIAUTH_INITIAL_ADMIN_EMAIL` | Required | Plain email address for one-time administrator bootstrap, up to 254 bytes and without whitespace or display-name syntax. |
| `UNIAUTH_LISTEN_ADDR` | `:8080` | HTTP listener address in `host:port` form. |
| `UNIAUTH_DATABASE_PATH` | `uniauth.db` | SQLite database path; parent directory must exist. |
| `UNIAUTH_LOG_FILE` | Empty; Compose defaults to `/data/uniauth.log` | Optional rotating JSON log file alongside stderr; parent directory must exist. |
| `UNIAUTH_ALLOW_LOOPBACK_HTTP` | `false` | Set exactly `true` to allow HTTP for the loopback public origin. |
| `UNIAUTH_MICROSOFT_CLIENT_ID` | Optional pair | Microsoft application Client ID for personal and organizational accounts. |
| `UNIAUTH_MICROSOFT_CLIENT_SECRET` | Optional pair | Microsoft application Client Secret. |
| `UNIAUTH_MICROSOFT_NATIVE_CLIENT_ID` | Optional | Public Microsoft Client ID returned in `POST /auth/providers` (`native.microsoft.client_id`) and accepted by `POST /auth/native`. Defaults to `UNIAUTH_MICROSOFT_CLIENT_ID` when omitted. |
| `UNIAUTH_MICROSOFT_NATIVE_CLIENT_IDS` | Optional | Additional comma-separated Microsoft native Client IDs. |
| `UNIAUTH_GOOGLE_CLIENT_ID` | Optional pair | Google OAuth Web Client ID, also returned as `native.google.web_client_id`. |
| `UNIAUTH_GOOGLE_CLIENT_SECRET` | Optional pair | Google OAuth client Secret. |
| `UNIAUTH_GOOGLE_IOS_CLIENT_ID` | Optional | Public Google iOS Client ID returned as `native.google.ios_client_id` in `POST /auth/providers` and accepted by `POST /auth/native`. |
| `UNIAUTH_GOOGLE_NATIVE_CLIENT_IDS` | Optional | Additional comma-separated Google native Client IDs. |
| `UNIAUTH_GITHUB_CLIENT_ID` | Optional pair | GitHub OAuth application Client ID. |
| `UNIAUTH_GITHUB_CLIENT_SECRET` | Optional pair | GitHub OAuth application Client Secret. |

At least one provider pair must be configured. Each pair is either complete or
omitted. Partial pairs or surrounding credential whitespace fail startup. Omitted providers appear
unavailable in the Console and cannot authorize product requests. Upstream
Secrets are deployment credentials and are not stored in SQLite.

Native Client ID variables (`UNIAUTH_GOOGLE_IOS_CLIENT_ID`,
`UNIAUTH_MICROSOFT_NATIVE_CLIENT_ID`, and the `_NATIVE_CLIENT_IDS` lists)
require the corresponding complete provider pair and reject surrounding
whitespace. Empty lists are omitted; nonempty lists reject empty entries,
surrounding whitespace, and duplicates. Invalid values fail startup. The
primary Client ID, any configured role-specific native Client ID, and any
additional native Client IDs form one deduplicated audience set for
`POST /auth/native`, and the same configuration supplies the public `native`
Client IDs returned by `POST /auth/providers`. The corresponding App must
also allow the provider and the selected authentication method. See the
[provider discovery](api.md#discover-configured-providers) and
[native verification](api.md#verify-a-native-provider-token) APIs.

The public origin requires HTTPS except for explicitly enabled `localhost` or
loopback IP development addresses. Product callbacks independently accept HTTP,
HTTPS, and permitted custom schemes; `UNIAUTH_ALLOW_LOOPBACK_HTTP` does not
control callbacks. The [API reference](api.md#applications-and-secrets) defines
callback syntax and dynamic loopback port matching. The server listener uses
HTTP; terminate TLS at a reverse proxy and configure the actual external origin.
The service does not infer its public origin from forwarded headers.

The [Docker Compose deployment reference](deployment.md) defines image publication,
environment deployment directories, and VM-owned `.env` configuration.

Console request-origin validation derives the browser-serialized origin from the
configured URL. Domain names use IDNA ASCII conversion and lowercase; valid IPv6
literals are serialized canonically. Ports are decimal without leading zeros;
HTTPS `443` and HTTP `80` are omitted. Thus `https://AUTH.example:00443/` accepts
browser requests with `Origin: https://auth.example`. Invalid configured domains,
IPv6 literals, scoped IPv6 addresses, and ports outside 0–65535 fail Console
initialization. This configuration normalization does not normalize incoming
headers: Console mutations still require exactly one canonical Origin matching
the expected string. The protected Console App callback preserves the configured
public URL spelling, with its final slash removed before `/console/auth/callback`
is added; the generated OAuth callback uses the same string. Browser navigation
and mutation Origin use the canonical origin. This keeps accepted uppercase hosts
and explicit default ports usable. Product callbacks use the registration and
matching rules in the API reference.

The Console reserves an App during configuration editing, enable/disable updates,
deletion, and Secret creation, detail updates, reset, and revocation. A new Secret
keeps its one-time plaintext display and ownership until the operator marks the
value saved and closes the dialog. A failed non-authentication write retains
ownership through a server-state reload; only that App is reconciled into the
current UI snapshot.
If the reload fails, `State unavailable` blocks new configuration actions until
explicit Refresh succeeds. An existing draft or delete confirmation may Retry or
Cancel under its retained owner, and a successful retry may conservatively leave
the unavailable marker until Refresh. A session-invalidating `401` returns to
OAuth login and discards idle drafts. Operations already in flight keep
their owners until their handlers settle: successful App or Secret issuance
retains its plaintext display through Saved and Done, and a failed operation
releases its retained owner. An unrelated request losing Console authentication
does not prove that pending issuance failed. These controls do not coordinate
separate Console browsers or API clients.

Protect runtime credentials and the database using deployment access controls.
The database contains application definitions and SHA-256 digests of randomly
generated 256-bit product Secrets, their names and descriptions, and lifecycle
metadata. It also stores Console platform accounts, linked normalized identity
profiles, and one-time bootstrap status. It stores no external product users, raw
provider `origin`, upstream tokens, identity results, login transactions, or
Console sessions.

Reset atomically revokes one active credential and issues a new ID and key with
the same name and description. Its old key stops authenticating after commit,
so update the product with the new value immediately. If the one-time response
is lost, create another Secret; the reset value cannot be recovered or replayed.

## Platform login and administrator bootstrap

The Console supports OAuth only through configured Microsoft, Google, and GitHub
providers, including supported personal and organizational Microsoft identities.
Password login and its configuration variables are removed. In the existing deployment `.env`, specify the initial administrator
email and provider credential pairs:

```dotenv
UNIAUTH_INITIAL_ADMIN_EMAIL=sychenjianjun@gmail.com
```

The [deployment template](../../deploy/.env.example) leaves this value empty;
set it explicitly before starting the service. It must be a plain email address
of at most 254 bytes, without whitespace, display names, or angle brackets.
Startup also requires at least one complete provider pair.

Startup records the pending bootstrap email without creating a seed account.
The first Google or GitHub normalized identity matching that email with
`email_verified=true` atomically claims administrator authority for its actual
platform account, through sign-in or explicit linking. Email matching is
case-insensitive; it never merges accounts. Microsoft's unknown verification value
cannot claim that authority. A deployment configured only for Microsoft can
serve ordinary users, but needs a Google or GitHub provider with matching verified
email evidence to claim its administrator.

Bootstrap trusts the provider's assertion that the selected email was verified.
This is not a fresh mailbox challenge or a guarantee of continued mailbox
control. After the claim, administrator authority remains bound to the stable
platform account regardless of later profile-email or deployment-email changes.
Before the claim, restarting with a different configured email updates the pending
bootstrap target. Changing this value after the claim does not transfer the role
or grant another administrator. No password or credential fallback exists.

Stable provider-qualified IDs identify accounts. Signing in with a new identity
creates a new account, even if its email matches another account. To use multiple
login methods for one account, sign in to that account and explicitly link each
additional identity before signing out. Linking requires the initiating session
to stay live until completion and rejects an identity owned by another account.

After listener reservation, service initialization provisions the protected
Console App with the exact callback `<UNIAUTH_PUBLIC_URL>/console/auth/callback`
and all configured providers. Its backend-only random Secret rotates during that
initialization, including on restart; only its digest persists. Ordinary
management cannot list, edit, delete, or issue credentials for that App. The
Console retrieves its result in process through the gateway's authenticated
handover operation, sharing the external HTTP result's expiry and single-use rules.

Administrators can view minimal user summaries and created-App counts only.
They manage their own Apps under the same ownership restrictions as other users.
The [platform decision](../../.agents/notes/implemented/architecture/2026-10-13-public-oauth-platform.md)
owns bootstrap trust, account linking, and restricted administrator authority;
the [API reference](api.md) defines login, linking, and user-list responses.

## Product SDK configuration

The product SDKs use a UniAuth base origin and App ID from the Console. A
confidential client also requires an App Secret; a public client selects public
mode and must not embed a Secret. The SDKs do not load service environment
configuration automatically. Native provider SDKs obtain tokens for a Client ID
accepted by the deployment's provider configuration.

Both clients require HTTPS for their gateway base origin unless loopback HTTP
is explicitly enabled. Go uses `AllowLoopbackHTTP`; JavaScript uses
`allowLoopbackHTTP`. Product callbacks accept HTTP, HTTPS, and permitted custom
schemes independently of those options. The default request deadline is 30
seconds. A Go caller-provided HTTP client controls its timeout; JavaScript uses
`timeoutMs` and composes the per-request caller AbortSignal with its deadline.
The SDK performs no automatic result retry or redirect following.
A failed response may mean the server already consumed the code, so the product
starts a new login rather than treating a repeated request as recovery.

[The SDK reference](sdks.md) describes constructor fields, callback validation,
the mandatory normalized identity fields, nullable values, complete `origin` and
raw JSON fidelity, and local Go/packed JavaScript use. Packages are delivered
as source and locally validated artifacts; no registry publication or Go release
tag is established by this task.

## Provider registration

Register these exact callbacks at each upstream provider, replacing the origin
with `UNIAUTH_PUBLIC_URL`:

| Provider | Callback | Requested scopes and identity sources |
| --- | --- | --- |
| Microsoft | `https://auth.example/auth/callback/microsoft` | `openid profile email https://graph.microsoft.com/User.Read`; mandatory validated ID claims and optional Graph `/me` and photo enrichment. |
| Google | `https://auth.example/auth/callback/google` | `openid profile email`; validated ID claims and UserInfo. |
| GitHub | `https://auth.example/auth/callback/github` | `read:user user:email`; authenticated user profile and all email pages. |

Microsoft registration must support accounts in any organizational directory
and personal Microsoft accounts (`AzureADandPersonalMicrosoftAccount`). Register
the delegated Graph `User.Read` permission. Organizational consent, administrator
approval, and access policies may be required by each tenant; UniAuth does not
manage tenant consent. National clouds are not supported. Authorization and token
exchange use fixed public-cloud `common` endpoints. Every authorization request
includes `prompt=select_account` to request the account chooser, including
remembered accounts and an option to use another account. The chooser does not
guarantee a particular guest directory. This policy covers product login, Console
login, and identity linking; it has no App or SDK setting. The verified token must
contain a GUID `tid`, matching public-cloud v2 issuer, and nonempty `oid`.
The personal tenant remains `9188040d-6c67-4c5b-b112-36a304b66dad`. Code exchange,
token verification, stable identity claims, and typed token email/name are
mandatory and retain the existing
20-second core budget. Graph `/me` and photo enrichment then share a separate
fixed 3-second budget derived from the original caller context, with profile
attempted before photo. The photo request proceeds while budget remains even
when profile retrieval fails. Neither budget is a new environment setting.

Microsoft Graph network, HTTP, JSON/schema, and image-validation failures make
only the affected optional source unavailable. An incompatible known profile
field rejects that entire Graph profile; accepted sources remain intact.
Failed or unattempted `origin.profile`/`origin.photo` keys are omitted. Only
confirmed photo `404` produces `photo: null`; an unavailable photo leaves the
avatar `null` without asserting confirmed absence. Accepted Graph mail and name
retain priority over token attributes. Caller cancellation, shutdown, and the
gateway's 30-second callback deadline remain fatal. The
[API reference](api.md#microsoft-optional-profile-enrichment) owns source-presence
and attribute-selection rules.

Google performs OIDC discovery during startup and must have a reachable discovery
endpoint. Microsoft and Google fetch signing keys when verification needs them.
Microsoft uses the fixed common JWKS endpoint and issuer-scoped signing keys; token claims
and headers do not select a network destination.
Products do not register their callback URLs with the upstream providers;
product callbacks are registered in the UniAuth Console.

Provider scopes define which identity information can be obtained. Adapters
return standard identity fields alongside complete raw source objects in
`origin`; tokens and authorization codes remain internal to the authentication
flow. Missing source attributes stay missing in `origin`, while unavailable
standard strings and unknown verification values are `null`. Microsoft photo
bytes also supply the standard avatar data URL without an additional request.
The [API reference](api.md) owns the response fields, selection rules, and errors.

## State, limits, and failure behavior

SQLite uses embedded Goose migrations, one database connection, WAL journaling,
full synchronous writes, and a five-second busy timeout. Application and Secret
configuration, platform accounts, and linked identities survive restarts. Embedded
migration 3 intentionally deletes every pre-platform App and Secret and creates
the final owner-scoped platform schema. Recreate product registrations and replace
product backend credentials after the upgrade. No legacy rows are assigned to an
administrator, and no old-data compatibility branch is retained. Later startups
preserve newly created user accounts and Apps while rotating the private Console
credential.

Migration 4 rewrites Microsoft Console link keys from `microsoft:<tid>:<oid>` to
`msft:<oid>@<tid>` for the supported personal tenant. It preserves the linked
account, profile metadata, link time, administrator authority, owned Apps, and
credentials. An existing target key causes the transactional migration and
startup to fail; no conflicting link is merged or deleted. Resolve that conflict
explicitly before restarting. External products own their stored identity keys
and must coordinate a migration or normalize both wire forms before consuming
the new output. The
[Microsoft identity decision](../../.agents/notes/implemented/architecture/2026-11-11-microsoft-identity-key.md)
records the key migration.

Back up the live SQLite database with a SQLite-aware method or stop the process
before copying its files. A backup preserves the old registration data for
reference; the new schema does not reuse those credentials. The
[platform decision](../../.agents/notes/implemented/architecture/2026-10-13-public-oauth-platform.md)
owns this deliberate reset. The [Secret metadata decision](../../.agents/notes/implemented/feature/2026-10-13-secret-metadata.md)
retains metadata rules and the prior migration's rationale.

The following limits are fixed by service composition:

| Resource | Limit |
| --- | --- |
| Provider login transaction lifetime | 10 minutes. |
| Completed identity result lifetime | Exactly 5 minutes from result creation. |
| Expired transaction/result cleanup | Every minute; claims also check expiry directly. |
| Transactions, including in-progress claimed callbacks | 10,000 and 32 MiB of accounted state. |
| Pending results | 10,000 and 64 MiB of accounted state. |
| Provider HTTP timeout and core exchange deadline | 20 seconds. |
| Microsoft optional Graph profile and photo enrichment | 3 seconds shared after successful core authentication, bounded by the original caller context. |
| Callback processing deadline | 30 seconds. |
| Each upstream response | 8 MiB; combined GitHub email response pages also limited to 8 MiB. |
| Console session | 8 hours; at most 1,000 live sessions. |
| Pending Console login or link | 10 minutes; at most 1,000 pending flows. |
| HTTP request body | 1 MiB globally, with smaller endpoint-specific limits. |
| HTTP header size | 16 KiB. |
| HTTP read-header / read / write / idle timeout | 5 / 15 / 45 / 60 seconds. |
| Graceful shutdown deadline | 15 seconds. |

Accounted cache bytes include retained token strings and payloads, not all Go
allocator overhead. Count and byte limits reject new work explicitly rather than
evicting accepted live entries. Standard fields and complete `origin` sources
both count toward result size, including the Microsoft avatar data URL and its
retained source photo. Accepted source data is never truncated. An upstream size
limit makes a mandatory source fail authentication or a Microsoft optional source
unavailable. A result exceeding cache capacity is rejected as a whole.

Deploy a single UniAuth instance. Authorization, provider callbacks, and result
retrieval must reach the process holding the transient state. Multiple replicas
require an explicit state or routing design. A restart loses outstanding login
transactions, pending results, and Console sessions. Products start a fresh
login; platform accounts, links, and owned App configuration remain.

On SIGINT or SIGTERM, the HTTP server stops accepting requests and drains
accepted requests within the shutdown deadline before releasing transient state
and closing SQLite. Mandatory provider failures terminate the flow; unavailable
Microsoft Graph enrichment is recorded without discarding verified identity.
Caller cancellation and shutdown remain fatal. No retry store recovers an
already consumed result.

## Logs and readiness

The service writes structured JSON logs to stderr. Setting `UNIAUTH_LOG_FILE`
also appends those records to a file. Its parent directory must already exist
and be writable. New files use mode `0600`; existing files retain their
permissions. A successful listener reservation precedes opening the log file,
and opening the file precedes stateful service initialization. An invalid or
unwritable configured file fails startup. A runtime output failure cancels the
service, drains accepted requests, and returns the original logging failure.

Each active file is limited to 10 MiB. Before a record would exceed that limit,
the service rotates the active file to `.1`, shifts older backups to `.2` and
`.3`, and removes the oldest backup. Files remain uncompressed. Restart appends
to the active file and preserves the same retention limit. Rotation failures
propagate like write failures. Only one process may own a configured log path.
Compose enables `/data/uniauth.log` in its persistent volume even when an existing
VM `.env` omits `UNIAUTH_LOG_FILE`; explicitly setting the variable to an empty
string selects stderr only. See [deployment diagnostics](deployment.md#diagnostic-log-files)
for collection commands.

HTTP logs contain sanitized operation names, request IDs, status, method, and
duration. Authentication logs also carry available login operation ID, App ID,
provider, phase, and safe error categories. A successful result claim inherits
its operation ID from the live result; later unavailable claims cannot recover
that correlation after deletion. Cleanup logs report aggregate expired-entry counts.

Provider diagnostics emit `provider operation` records with `component=provider`,
`request_id`, `operation_id`, `app_id`, and `provider`. Each observed stage has
`phase=started` and `phase=completed`. Stage names identify `token_exchange`,
`identity_verification`, `profile_retrieval`, and `photo_retrieval`; shared OIDC
stages also cover Google. `elapsed_ms` measures time since provider exchange
started. Completion includes `duration_ms`, `outcome`, and sanitized
`error_cause` and `error_type` on failure. `budget_remaining_ms`, when a context
deadline exists, measures the remaining shared budget at that record's event.
ID verification duration includes waiting for the shared JWKS cache. The keyset
fetches in a shared background context, so those requests do not inherit an
individual login's HTTP trace. Microsoft core authentication has its existing
20-second budget. Graph enrichment then reports the remaining separate shared
3-second budget; the original caller and 30-second gateway callback deadlines
still apply. Diagnostics do not extend those deadlines.

A successful Microsoft identity with unavailable enrichment emits one
`WARN` record with message `Microsoft profile enrichment incomplete`,
`component=provider`, `stage=profile_enrichment`, `phase=completed`, and
`outcome=partial`. `unavailable_sources` lists failed or unattempted sources in
fixed `profile`, `photo` order. The record retains `elapsed_ms` and existing
request, operation, App, and provider correlation. Per-stage failure records
retain their safe error metadata. A confirmed photo `404` alone emits no partial
warning; caller cancellation or shutdown terminates authentication without that
summary. Identity fields, tokens, and response bodies remain excluded.

Observed HTTP fields identify where time was spent. `dns_start_ms`, `dns_done_ms`,
`connect_start_ms`, `connect_done_ms`, `tls_start_ms`, `tls_done_ms`,
`connection_ms`, `request_written_ms`, `first_byte_ms`, `headers_ms`, and
`body_complete_ms` are offsets from stage start. `body_duration_ms` measures body
reading. Available response and connection fields include `status`, `protocol`,
`connection_reused`, `remote_ip`, and `remote_family`. Unobserved measurements
are omitted, including network work skipped by a cached signing key or reused
connection. Status and protocol remain available when response-body reading fails.
A profile stage starting with little remaining budget implicates earlier work;
a promptly written request with no first byte implicates response waiting;
received headers followed by a body timeout identify response-body waiting.

Authorized management mutations emit `console management operation` events with
`operation_id`, `request_id`, `action`, `actor_account_id`, `affected_app_id`,
`phase=completed`,
`outcome`, `error_category`, and HTTP `status`. Supported actions are `app.create`,
`app.update`, `app.delete`, `secret.create`, `secret.update`, `secret.reset`, and
`secret.revoke`. The response header `X-Operation-ID` correlates the completed
operation with its request; successful creation logs the generated App ID.
Failed mutations retain safe status and error-category information without
Secrets, App display values, or
Secret names and descriptions.

Management audit includes the opaque platform account ID for actor correlation.
Identity payloads, upstream identity IDs, email addresses, Secrets, tokens, result
codes, states, request and response bodies, raw upstream error text, and full
URLs with sensitive query parameters are excluded from application logs. Typed
error categories and numeric upstream IP addresses support diagnosis without
recording credentials or provider payloads. Configure reverse-proxy logs to
preserve that policy as well.
Health and readiness routes are described in the [API reference](api.md).

## Build and validation

Run `make setup` once, then `make build`, `make check`, and `make test`. The build
embeds production Console assets in `.tmp/bin/uniauth`; Node.js and pnpm are
required for building, not serving that executable. Dependency versions are
pinned in [go.mod](../../go.mod), [root package.json](../../package.json), and
[Console package.json](../../web/console/package.json). Build caches, dependency
stores, test artifacts, and temporary browser data belong under `.tmp/`.

The GitHub Actions Check job runs on `ubuntu-24.04`, supported by the pinned
Playwright 1.58.2 browser and system-dependency installer. It runs `make setup`,
`make build check test`, Chromium installation with system dependencies, and
`pnpm test:browser`. Browser downloads use the workspace's `.tmp/browsers/`.
The [runner decision](../../.agents/notes/implemented/process/2026-11-11-supported-check-runner.md)
records why the operating-system label is explicit.

`make coverage` invokes go-cov `v0.1.0` using [.go-cov.toml](../../.go-cov.toml)
separately for the service module and standalone Go SDK module, with `GOWORK=off`.
The profiles are `.tmp/coverage.out` and `.tmp/sdk-go-coverage.out`.
It enforces 90% total, 85% package, and 80% function coverage, requires critical
blocks covered, and enables race detection with a three-minute test timeout.
No packages, files, or functions are excluded; inherited policy override
variables are cleared by the coverage script. `make test` also runs Console and
JavaScript SDK tests, a packed JavaScript consumer and declaration check, and a
standalone external Go consumer. The isolated `e2e/sdk/` module then runs both
clients against the Go authentication handler and SQLite configuration with a
fixture provider, race detection, and a two-minute timeout. `make sdks` builds the Go module and JavaScript
output independently; `make build` includes those builds. `make check` validates
active documents and skill metadata, formatting, Go vet for service, SDK,
integration, and browser-fixture modules, frontend/SDK types, and frontend/SDK
formatting.

`make test-release` runs Python standard-library tests for UTC release dates,
published-tag sequences, registry pagination, and failure handling. `make test`
includes this gate; these fixtures do not publish an image or deploy a service.

`make browser` runs Playwright against production server composition with
controlled OAuth providers from the standalone `e2e/browser/` fixture module,
fresh SQLite data, and the interactive mockup. Use an existing Chromium executable
with
`PLAYWRIGHT_CHROMIUM_EXECUTABLE`, or place a temporary Playwright browser install
under `.tmp/`. The browser harness uses local loopback HTTP, fixture OAuth providers,
isolated runtime data, one worker, and no automatic retries. It exercises the
Console through gateway authorization, provider and Console callbacks, one-time
handover, and session creation, as well as account linking and owner isolation.
Injected adapters do not prove interactive Microsoft, Google, or GitHub login.
