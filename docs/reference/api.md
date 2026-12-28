# API Reference

UniAuth uses a small HTTP protocol for App-aware provider discovery, product
login, and one-time identity retrieval. Products can use a confidential backend
with an App Secret or a public client with PKCE. Microsoft and Google use OIDC
upstream; this downstream protocol does not issue ID tokens, access tokens,
refresh tokens, or central login sessions.

[Go and JavaScript SDKs](sdks.md) implement confidential and public product
login, provider discovery, and native token verification. They validate URLs and
callback parameters and preserve complete identity data.
Products retain atomic browser-bound pending-state consumption and session
ownership. A retrieval SDK sends one POST and does not follow redirects
or retry a consumed code.

The gateway public origin requires HTTPS except for explicitly enabled loopback
HTTP. Product callbacks have their own registration and matching rules.
Authentication and Console API responses use `Cache-Control: no-store` and
`Referrer-Policy: no-referrer`. Requests have an `X-Request-ID` for log correlation.
Errors use this JSON shape unless an unsupported route or HTTP method is handled
by the HTTP router itself:

```json
{"error":{"code":"invalid_request","message":"The authentication request is invalid."}}
```

## Product login

### Discover configured providers

`POST /auth/providers` returns the configured login choices and public native
Client IDs for an App. Require `Content-Type: application/json` and one JSON
object with no duplicate or unknown fields. The body is limited to 16 KiB. An
enabled App with `secret` may use HTTP Basic with its App ID and Secret and a
body containing only `redirect_uri`. An enabled App with `pkce` or
`public_native` may omit `Authorization` and send `app_id`. Public Apps with
`public_native` may omit `redirect_uri`; confidential Apps and `pkce`-only
public Apps require `redirect_uri`:

```http
POST /auth/providers HTTP/1.1
Host: auth.example
Content-Type: application/json

{"app_id":"APP_ID","redirect_uri":"http://127.0.0.1:49152/callback"}
```

A supplied Authorization header must be a single valid HTTP Basic credential.
When supplied, `redirect_uri` contains 1–2048 valid UTF-8 bytes and must match
one of the App's registered callbacks under the rules below.

A successful response is `200` with a non-null `providers` array and a non-null
`native` object:

```json
{
  "providers": ["microsoft", "google", "github"],
  "native": {
    "microsoft": {
      "client_id": "MICROSOFT_CLIENT_ID"
    },
    "google": {
      "web_client_id": "GOOGLE_WEB_CLIENT_ID",
      "ios_client_id": "GOOGLE_IOS_CLIENT_ID"
    }
  }
}
```

The array is the intersection of the current App's allowed providers and the
service's configured provider registry, ordered `microsoft`, `google`, `github`.
`{"providers":[],"native":{}}` is a valid result when the intersection is empty.

`native` contains public OAuth Client IDs only and never includes any Secret.
Entries are returned only for native-capable providers (`microsoft`, `google`)
present in `providers` when native verification is authorized for the caller:
HTTP Basic (`secret`) or a public App with `public_native`. A `pkce`-only public
App receives `"native":{}`. `native.microsoft.client_id` uses
`UNIAUTH_MICROSOFT_NATIVE_CLIENT_ID` when configured, otherwise
`UNIAUTH_MICROSOFT_CLIENT_ID`. `native.google.web_client_id` is
`UNIAUTH_GOOGLE_CLIENT_ID`, and `native.google.ios_client_id` is present when
`UNIAUTH_GOOGLE_IOS_CLIENT_ID` is configured.

Discovery reads current App configuration. Disabled or removed Apps and, for
Basic authentication, reset or revoked credentials stop working on subsequent
requests.

| HTTP status | Error code | Meaning |
| --- | --- | --- |
| `400` | `invalid_request` | Invalid JSON, content type, unsupported fields, callback syntax, or unregistered callback. |
| `401` | `invalid_app` | Invalid credentials or authentication method, revoked or reset Secret, missing App, or disabled App. |
| `503` | `service_unavailable` | Authentication service is shutting down or unavailable. |
| `500` | `internal_error` | Application configuration could not be read. |

Discovery creates no login transaction, identity result, browser cookie, or
session. It reports configuration availability, not upstream credential health,
consent, or the success of a future login. `GET /auth/authorize` rechecks the
current App, provider, and callback when the browser navigates there. Products
must expose discovery failures separately from a valid empty list and keep App
Secrets on their backend. The public Console provider flags describe global
configuration and are not an App-aware substitute.

### Start authorization

`GET /auth/authorize` requires exactly one nonempty value for each parameter:

| Parameter | Meaning | Maximum UTF-8 bytes |
| --- | --- | --- |
| `app_id` | Registered, enabled App ID. | 128 |
| `provider` | `microsoft`, `google`, or `github`, configured on the service and allowed by the App. | 32 |
| `redirect_uri` | Callback matching an App registration. | 2048 |
| `state` | Random product login state bound to the initiating browser. | 2048 |

An App must enable `secret` or `pkce`. Optional `code_challenge` and
`code_challenge_method` must appear together; the challenge contains 43–128
ASCII characters from `[A-Za-z0-9_-]` and the method must be `S256`. An App
without `secret` must provide both. The challenge binds the resulting identity
to the product's verifier and is separate from the gateway's upstream PKCE.

On success UniAuth returns `302` to the provider and creates a ten-minute
transaction. A separate random provider state, PKCE verifier, and OIDC nonce
belong to this transaction. A unique HttpOnly, SameSite=Lax flow cookie binds
it to the browser; simultaneous login tabs have separate cookies. HTTPS flow
cookies use the `__Host-` prefix and Secure attribute.

Microsoft authorization always includes `prompt=select_account`, requesting an
account chooser with remembered accounts and an option to use another account.
This provider policy applies to product login, Console login, and identity linking
through the shared gateway.

The product's `state` is preserved independently. It must remain pending in the
product and be validated against that browser before result retrieval. UniAuth
does not establish the product's login session.

```text
GET /auth/authorize?app_id=APP_ID&provider=github&redirect_uri=https%3A%2F%2Fproduct.example%2Fauth%2Fcallback&state=PRODUCT_STATE
```

Invalid or disallowed requests return `400 invalid_request`. Capacity exhaustion
returns `503 capacity_exceeded`. A provider that cannot start authorization
returns `502 provider_failed`. Internal failures return `500 internal_error`.

### Provider callback and product callback

Providers return to `GET /auth/callback/{provider}`. UniAuth validates the
provider state and browser cookie, consumes the transaction, performs the
authorization-code exchange, and validates the identity. An enabled App, allowed
provider, and callback registration are checked again before result creation.
Microsoft code exchange and mandatory ID-token validation remain required.
Unavailable optional Graph enrichment can still produce a successful identity
result; caller cancellation and callback deadlines remain fatal. See
[Microsoft enrichment](#microsoft-optional-profile-enrichment).

Success returns `302` to the approved product callback:

```text
https://product.example/auth/callback?code=RESULT_CODE&state=PRODUCT_STATE
```

The redirect uses the actual callback supplied at authorization, including an
accepted dynamic port. Existing non-reserved callback query parameters remain
present. After a valid transaction has been claimed, provider denial, provider failure, or result
capacity exhaustion returns the same callback with `error` and the original
product `state`, without `code`:

```text
https://product.example/auth/callback?error=provider_denied&state=PRODUCT_STATE
```

Callback error values are `provider_denied`, `provider_failed`, and
`capacity_exceeded`. Malformed provider callbacks return `400 invalid_request`
directly. Missing, expired, already consumed, mismatched, or browser-unbound
transactions return `410 transaction_unavailable` directly. If the App or its
authorization configuration changes during provider completion, the transaction
can fail directly without redirecting to the product.

### Retrieve the identity result

`POST /auth/result` requires `Content-Type: application/json` and one object
without duplicate or unknown fields. The body is limited to 2048 bytes and the
nonempty `code` to 512 UTF-8 bytes. An enabled App with `secret` may authenticate
with HTTP Basic using its App ID and an unrevoked Secret. Its body contains
`code` and, for a challenge-bound result, `code_verifier`:

```json
{"code":"RESULT_CODE","code_verifier":"VERIFIER"}
```

An enabled App with `pkce` may omit `Authorization` and send all three fields:

```json
{"app_id":"APP_ID","code":"RESULT_CODE","code_verifier":"VERIFIER"}
```

A supplied Authorization header must be one valid HTTP Basic credential.
The verifier contains 43–128 ASCII characters from `[A-Za-z0-9._~-]`.
UniAuth compares its S256 challenge in constant time when the result is bound
to a challenge. A result without a challenge can be consumed only with a Secret
and without a verifier. Ownership, expiry, verifier checks, and deletion are
atomic. Wrong credentials, another App's request, and an incorrect verifier do
not consume the rightful live result. Concurrent valid claims yield one success.

The five-minute lifetime starts when the complete payload is ready and inserted.
A result is unavailable at or after its deadline even if cleanup has not run.
Codes are also lost on restart. A response lost after consumption requires a new
login; repeating the retrieval cannot recover the identity.

| HTTP status | Error code | Meaning |
| --- | --- | --- |
| `400` | `invalid_request` | Invalid JSON, content type, unsupported fields, code, or verifier format. |
| `401` | `invalid_app` | Invalid credentials or authentication method, revoked Secret, missing App, or disabled App. |
| `410` | `result_unavailable` | Unknown, expired, consumed, other-App, or verifier-mismatched code. |
| `503` | `service_unavailable` | Authentication service is shutting down or unavailable. |
| `500` | `internal_error` | Application configuration could not be read. |

Unavailable codes reveal no historical reason. An incorrect verifier does not
consume a live result; an expired or consumed result requires a new login.
Products consume their pending `state` on success or failure and start a fresh
flow when needed.

### Verify a native provider token

`POST /auth/native` verifies an ID token obtained from a Google or Microsoft
native provider SDK and returns the [identity JSON](#identity-json) directly.
It creates no browser transaction, result code, or product session. GitHub is
not supported by this endpoint. The App must be enabled and allow the selected
provider, which must be configured on the service.

Send `Content-Type: application/json` with one object, no duplicate or unknown
fields, and at most 16 KiB. An App with `secret` can authenticate with one HTTP
Basic App ID/Secret credential and omit `app_id`. A public App with
`public_native` omits `Authorization` and supplies `app_id`:

```json
{"app_id":"APP_ID","provider":"google","id_token":"ID_TOKEN","nonce":"NONCE"}
```

`provider` is `google` or `microsoft`. `app_id` is nonempty and at most 128
UTF-8 bytes; `id_token` is nonempty and at most 8192 bytes. Optional `nonce` is
nonempty when present and at most 512 bytes. Optional `access_token` is nonempty
when present, at most 4096 bytes, and accepted only for Microsoft. All supplied
strings must be valid UTF-8. A supplied Authorization header selects Basic
authentication; including `app_id` with it is invalid.

Verification checks the signature, issuer, expiration, issued-at, subject,
audience, authorized party, and nonce against the request. The token nonce must
equal the supplied nonce; when omitted, the token nonce must be empty or absent.
The allowed audiences comprise the provider's primary Client ID and configured
native Client IDs (`UNIAUTH_GOOGLE_IOS_CLIENT_ID`,
`UNIAUTH_MICROSOFT_NATIVE_CLIENT_ID`, and the `_NATIVE_CLIENT_IDS` lists),
sharing the same configuration returned by `POST /auth/providers`. Multiple
audiences require an authorized party;
when present it must be an allowed Client ID. Microsoft native verification
accepts personal accounts and checks the access-token hash when applicable.
It attempts optional Graph enrichment only when `access_token` is supplied;
enrichment shares a three-second budget. The browser flow also supports
global-public-cloud organizational accounts.

| HTTP status | Error code | Meaning |
| --- | --- | --- |
| `400` | `invalid_request` | Invalid body, fields, content type, or unavailable/disallowed provider. |
| `401` | `invalid_app` | Invalid credentials, disabled or unknown App, or disallowed authentication method. |
| `401` | `invalid_token` | Token validation failed. |
| `502` | `provider_failed` | Provider verification, upstream access, or identity serialization failed. |
| `503` | `service_unavailable` | Authentication is shutting down or unavailable. |
| `500` | `internal_error` | App lookup or request processing failed. |

Products own the nonce and the authentication context in which the provider
token was obtained, as well as account linking and session policy.

## Identity JSON

Every successful response includes these seven fields:

```json
{
  "provider": "github",
  "id": "github:123456",
  "email": "person@example.com",
  "email_verified": false,
  "name": null,
  "avatar_url": "https://avatars.githubusercontent.com/u/123456",
  "origin": {
    "profile": {
      "id": 123456,
      "login": "example",
      "email": null,
      "name": null,
      "avatar_url": "https://avatars.githubusercontent.com/u/123456"
    },
    "emails": [{"email": "person@example.com", "primary": true, "verified": false}]
  }
}
```

| Field | JSON type | Meaning |
| --- | --- | --- |
| `provider` | String | `microsoft`, `google`, or `github`. |
| `id` | Nonempty string | Stable provider-qualified identity key. |
| `email` | String or `null` | Selected provider email, without rewriting its value. |
| `email_verified` | Boolean or `null` | Upstream verification value when available; unknown is `null`, and explicit `false` remains `false`. |
| `name` | String or `null` | Provider display name; usernames are not substituted for absent names. |
| `avatar_url` | String or `null` | Provider image URL, or a data URL containing the fetched Microsoft photo. |
| `origin` | Object | Complete source-specific identity data obtained under granted scopes. |

Missing, null, and empty standard string attributes become `null`. Known fields
used by the mapping must have the expected JSON type when present and non-null;
a mismatch in a mandatory source fails authentication, including in a
lower-priority token field. An incompatible known field in Microsoft Graph
profile data rejects that optional source as a whole, following the enrichment
rules below. Unknown accepted source fields retain their original meaning. The API has no
`subject` or `sources` aliases. Whitespace and JSON object ordering are not
contractual.

SDKs validate that all seven fields are present with these types and retain
nullable values and explicit `false`. They expose the server's profile values
without deriving replacements from `origin`. Go retains `origin` as `Origin`
(`map[string]json.RawMessage`) and the entire received body as `RawJSON`; JavaScript retains
parsed unknown original data as `origin` and the body as `rawJSON`. Parsed
JavaScript numbers inside `origin` can lose integer or decimal precision; use
the retained raw JSON when exact representation matters.

### Provider field mapping

| Provider | `email` | `email_verified` | `name` | `avatar_url` |
| --- | --- | --- | --- | --- |
| Microsoft | Nonempty accepted Graph `profile.mail`, otherwise nonempty ID-token claim `email`. | `null`; the selected sources provide no verification flag. | Nonempty accepted Graph `profile.displayName`, otherwise nonempty ID-token claim `name`. | `data:<media-type>;base64,<base64-data>` from an accepted photo; `null` when photo enrichment is unavailable or Graph confirms absence. |
| Google | UserInfo `email`. | UserInfo `email_verified`, preserving boolean or `null` independently of whether an email is present. | UserInfo `name`. | UserInfo `picture`. |
| GitHub | Nonempty primary email from the complete `emails` list, otherwise nonempty public `profile.email`; `null` when neither is available. | `verified` from an email-list entry whose `email` exactly matches the selected value; `null` without a selected email, matching entry, or verification value. | Profile `name`. | Profile `avatar_url`. |

Google UserInfo is the canonical profile source; ID-token claims remain in
`origin` without supplying substitute profile values. Microsoft
`preferred_username` and `userPrincipalName` are not email fallbacks. GitHub
never selects an arbitrary non-primary email. Authentication success and an
upstream verification flag do not establish a product's account-linking,
email-ownership, or permission policy; each product owns those decisions.

### Stable identity and original sources

| Provider | Stable `id` | `origin` |
| --- | --- | --- |
| Microsoft | `msft:<oid>@<tid>` | Complete validated `id_token_claims`, plus accepted optional Graph `/me` as `profile` and `photo`. Failed or unattempted sources are omitted. |
| Google | `google:<sub>` | Complete validated `id_token_claims` and fetched `userinfo`, whose `sub` must match the ID token. |
| GitHub | `github:<numeric id>` | Authenticated `/user` as `profile`, and all pages of `/user/emails` as `emails`. |

Source JSON retains all obtained fields, including unknown attributes, explicit
nulls, false booleans, arrays, and nested objects. Missing source fields remain
missing; normalization never inserts or rewrites fields inside `origin`.

Microsoft `origin.photo` is `null` only when Graph confirms absence with `404`.
An accepted photo is an object with `content_type` and standard Base64
`data_base64`, preserving returned bytes. The corresponding `avatar_url` uses
the parsed image media type and the same Base64 data. It requires no additional
fetch; both representations count toward the result's memory limit. Unavailable
Microsoft profile or photo enrichment follows the rules below. Google and
GitHub source failures, including GitHub email-fetch errors, remain fatal; their
image URLs are not downloaded.

### Microsoft optional profile enrichment

The Microsoft adapter requires a successful authorization-code exchange and
complete ID-token verification, including issuer-scoped signature, public-cloud
tenant issuer, audience, time, nonce, and related claims. A GUID `tid` and a
nonempty `oid` remain mandatory; typed token `email` and `name` must be strings
or `null` when present.
Core failures terminate authentication. The existing core authentication budget
is 20 seconds.

After core authentication, Graph `/me` and photo enrichment share a separate
3-second budget derived from the original caller context. The adapter attempts
profile first, then photo while budget remains. A network, HTTP, JSON/schema,
or photo-validation error makes that source unavailable and is observable in
diagnostics. A profile with incompatible known normalization fields is rejected
as a whole; its raw response is not published. Accepted sources survive another
source's failure. Caller cancellation, shutdown, and the gateway's 30-second
callback deadline still terminate the flow, including after an optional timeout.
These fixed budgets have no new deployment or App setting.

Every success still contains all seven top-level identity fields. Complete
validated ID claims are always retained in `origin.id_token_claims`. Accepted
Graph fields keep their existing priority over token email/name. Failed or
unattempted `origin.profile` and `origin.photo` keys are omitted. A confirmed
photo `404` retains `origin.photo: null`; another photo failure does not assert
absence. `avatar_url` is `null` without an accepted photo, and token attributes
also remain nullable when unavailable. Neither usernames nor historical profile
values supply missing fields.

Products must check optional source presence before reading it. For example,
an identity may contain only `origin.id_token_claims`, with `email`,
`email_verified`, `name`, and `avatar_url` all `null`. This is a successful,
authenticated identity with unavailable personal attributes. The SDKs accept
that result with their existing seven-field types and retain the exact raw JSON.
The [Microsoft optional-profile decision](../../.agents/notes/implemented/architecture/2026-11-13-microsoft-optional-profile.md)
records the rationale, alternatives, and availability costs.

IDs are independent of product App Secrets. Email, display name, and login name
are attributes, not identity keys. Microsoft requires a verified tenant and
`oid`; there is no fallback identifier. OAuth credentials, raw signed
ID tokens, upstream authorization codes, and access or refresh tokens are
excluded from the identity package. The Microsoft `provider` value remains
`microsoft`; `msft` is the identity-key prefix, not a provider name.

Microsoft IDs use `msft:<oid>@<tid>`, where `tid` is the verified issuing
tenant. The personal tenant remains `9188040d-6c67-4c5b-b112-36a304b66dad`,
so existing personal IDs remain unchanged. Different tenants produce distinct
identities even when `oid` or email matches. Upgrades from
`microsoft:<tid>:<oid>` migrate Console identity links transactionally without
changing their platform account or ownership.
Conflicting old and new keys fail startup without merging or deleting identities.
External products own their stored identity mappings and must migrate those keys
or explicitly normalize both wire forms before accepting the new output. UniAuth
cannot migrate product databases.
The [Microsoft identity decision](../../.agents/notes/implemented/architecture/2026-11-11-microsoft-identity-key.md)
records the format and migration guarantees.

## Console API

The embedded UI lives at `/console/`; `/` redirects there. API clients use
`/console/api/` on the same origin. Every mutation requires exactly one `Origin`
header equal to the browser-serialized origin derived from `UNIAUTH_PUBLIC_URL`.
Configured domain names are converted to ASCII with IDNA and lowercased; valid
IPv6 literals are serialized canonically; numeric ports lose leading zeros and
default HTTPS `443` or HTTP `80` ports are omitted. For example,
`https://AUTH.example:443/` expects `Origin: https://auth.example`.

Only the configured origin is normalized. Incoming headers remain subject to
exact string comparison: `null`, trailing slashes, different ports or hosts,
multiple values, and noncanonical spellings are rejected. Authenticated mutations
also require `X-CSRF-Token` from the session endpoint. JSON bodies require
`application/json`, contain only supported fields, and are limited to 64 KiB.

### OAuth login and Console session

The Console is itself a protected App, managed by service startup. Anyone can
sign in through any configured provider. Provider availability is public:

| Method and path | Body | Success |
| --- | --- | --- |
| `GET /console/api/providers` | None | `200 {"providers":[{"id":"microsoft","available":true},...]}` for all three providers. |
| `POST /console/api/login` | `{"provider":"google"}` | `200 {"authorization_url":"..."}` and browser-binding cookie. |
| `GET /console/auth/callback` | Gateway callback `code` or `error`, plus `state`. | `303` to `/console/` after login or linking. |
| `GET /console/api/session` | None | `200 {"csrf_token":"...","user":{...}}`. |
| `POST /console/api/logout` | None | `204`, session removed and cookie cleared. |

Login has no password field. The selected provider must be configured; otherwise
it returns `400 invalid_provider`. Login requires the exact Origin but no prior
session or CSRF token. Follow the returned authorization URL in the browser.
The Console App uses the ordinary gateway flow and result retention rules.
Its callback retrieves the result through the same authenticated handover operation
in process; its App Secret is never sent to the browser.

While starting sign-in or identity linking, the selected Console button shows
`Connecting…`. Other provider buttons and conflicting workspace controls remain
disabled while that attempt owns the Console. OAuth progress does not insert the
unfinished App/Secret warning or resize the sign-in card. Start failures display
the error and permit retry; an interactive preview releases the controls on
completion. Where the Navigation API is available, stopping navigation before
departure restores the controls through that attempt's abort signal. A fixed
`Cancel sign-in` control is available once navigation starts, including when
that API is unavailable or navigation reports no completion. It stops the
browser load before releasing the controls. Returning to a cached page through
browser history also restores them. Linking keeps the current identity list
visible until departure; cancellation does not reload or fabricate an identity.

Console pending login state has a ten-minute lifetime and a separate random
HttpOnly, SameSite=Lax browser-binding cookie. State and binding are consumed
atomically. Missing or wrong binding, expired state, replay, and malformed or
ambiguous callback fields fail without creating a session. The callback accepts
exactly one nonempty `state` and either `code` or `error`, with no extra fields.
After processing it redirects to a clean Console URL; on failure that URL contains
only a safe `login_error` category: `invalid_callback`, `login_unavailable`,
`provider_failed`, `login_failed`, `identity_conflict`, or `session_capacity`.
Identity profiles and result codes are never forwarded to the Console page.

The Console session has a fixed eight-hour lifetime in process memory. Its
HttpOnly, SameSite=Strict cookie is Secure and named `__Host-uniauth_console`
under HTTPS; explicit local HTTP uses `uniauth_console`. A successful login
rotates its session and CSRF token. Logout, expiry, or restart invalidates it.
These sessions authorize Console access only and establish no product session
or central SSO session. Missing sessions return `401 unauthorized`; invalid
Origin or CSRF returns `403 invalid_origin` or `403 invalid_csrf`. Pending login
capacity exhaustion returns `503 login_capacity`; session capacity exhaustion
is reported through the callback redirect.

The session's `user` contains `id`, nullable `email`, `name`, and `avatar_url`,
`is_admin`, and `created_at`. Profile strings are nullable and timestamps use
RFC 3339. A successful sign-in refreshes account email, name, and avatar from that
identity, preserving nulls. A degraded Microsoft sign-in can clear a previous
avatar and replace previous Graph email/name with token values or `null`; stored
history is not used as an attribute fallback. Its existing account ID, authority,
and App ownership remain unchanged. Linking refreshes the linked identity's
metadata but does not change the account display profile. The account ID is a
generated platform ID distinct from its linked provider IDs.

### Platform accounts and linking

A previously unseen stable provider-qualified identity ID creates a Console
account. A known linked ID signs in to its existing account. Matching emails never
merge accounts or move identities. The Console allows repeated Microsoft linking
so personal and organizational identities can belong to the same account. Each
identity is displayed separately by its full stable ID; Google and GitHub retain
their existing linked-provider controls.

| Method and path | Body | Success |
| --- | --- | --- |
| `GET /console/api/identities` | None | `200 {"identities":[...]}` for the authenticated account only. |
| `POST /console/api/identities/link` | `{"provider":"github"}` | `200 {"authorization_url":"..."}` and a separate flow cookie. |

Each linked identity contains `provider`, stable `id`, nullable `email`,
`email_verified`, and `name`, plus `linked_at`. Verification is boolean or `null`;
unknown is not treated as verified. No raw provider `origin` or token is stored
or returned by these account endpoints.

Linking requires a live authenticated session, exact Origin, and CSRF. Its
pending flow records that initiating account and session. The callback must
retain the correct browser binding and the initiating session must remain live
through final attachment; logout or expiry prevents the link. A Strict session
cookie may be absent after a cross-site provider redirect, so the separate Lax
flow cookie supplies browser binding. If a session cookie is present, it must
identify the initiating session. An identity already attached to the same account
can be linked idempotently; one belonging to another account fails with the
callback's `identity_conflict` category. Signing in to that other identity first
creates a separate account, so link additional identities from the existing
account's controls.

### Administrator visibility

Initial administrator authority is claimed once by the first Google or GitHub
normalized identity whose email matches `UNIAUTH_INITIAL_ADMIN_EMAIL`
case-insensitively and has
`email_verified=true`. Microsoft email verification is `null` and cannot claim
bootstrap authority. This trusts the provider's verification assertion; it does
not perform a fresh mailbox challenge. The claim attaches authority to the actual
platform account. Subsequent identity-email or deployment-email changes do not
transfer the role. See [configuration](configuration.md) for bootstrap operations.

`GET /console/api/users?cursor=OPAQUE_CURSOR&limit=50` requires administrator
authority, checked against durable account state. Its response is:

```json
{
  "users": [{
    "id": "PLATFORM_USER_ID",
    "email": "person@example.com",
    "name": "Example person",
    "created_at": "2026-10-13T00:00:00Z",
    "app_count": 2
  }],
  "next_cursor": null
}
```

The default page size is 50; `limit` must be a decimal integer from 1 through 100.
`cursor` is an opaque continuation value. Queries permit each supported parameter
once; extra or duplicate parameters, malformed cursors, and invalid limits return
`400 invalid_input`. `next_cursor=null` means no following page. Ordinary users
receive `403 forbidden`.

User summaries contain only `id`, nullable `email` and `name`, `created_at`, and
`app_count`. The system Console App is excluded from counts. Administrators have
no API to inspect other users' identities, App details, callbacks, providers,
Secrets, or management actions. Administrator authority grants no owner bypass.

### Applications and Secrets

All App and Secret operations are scoped to the authenticated platform account.
The service derives ownership from the session; requests supply no owner ID.
Listing returns only that account's Apps. Reading, changing, or addressing
another account's App or the protected system Console App returns `404 not_found`,
including for an administrator. Ownership and system-App checks occur within the
same query or transaction as each operation.

App creation requires application configuration. Include `initial_secret` to issue
a credential in the same operation:

```json
{
  "name": "Example product",
  "enabled": true,
  "redirect_uris": ["https://product.example/auth/callback"],
  "providers": ["microsoft", "google", "github"],
  "auth_methods": ["secret", "pkce", "public_native"],
  "initial_secret": {
    "name": "Production backend",
    "description": "Used by the production API.\nRotate after deployment."
  }
}
```

Omit `initial_secret` to create an App with no credentials. The response then
contains only `app`; `secret` and `secret_id` are absent. A supplied
`initial_secret` must be an object with valid Secret metadata; `null` is invalid.
An App without a Secret can use the public PKCE routes when `pkce` is enabled.

`PUT /console/api/apps/{id}` accepts `name`, `enabled`, `redirect_uris`,
`providers`, and `auth_methods`; it does not create or edit a Secret. Omitted
`auth_methods` defaults to `["secret"]` on creation and replacement. The field
is a nonempty array of unique values from `secret`, `pkce`, and `public_native`.
`public_native` enables native token verification using the App ID. Methods can
be combined, and the Console exposes these choices in App settings. The protected
Console App always uses `secret`.

App names contain 1–128 UTF-8 bytes without surrounding whitespace. Each App
has 1–3 unique supported provider IDs and at most 16 unique callbacks. `secret`
or `pkce` requires at least one callback; an App with only `public_native` can
use an empty array.

Callbacks contain 1–2048 valid UTF-8 bytes, no control characters, userinfo,
fragment, opaque URI, or reserved `code`, `state`, or `error` query parameter.
HTTP and HTTPS require a host. Custom schemes must be lowercase, begin with a
letter, and continue with letters, digits, `+`, `-`, or `.`. They require an
authority or an absolute single-slash path, such as
`com.example.app:/oauth2redirect`. The schemes `javascript`, `data`, `vbscript`,
`blob`, `file`, `about`, `ftp`, `ws`, `wss`, `mailto`, and `tel` are prohibited.

Matching uses the exact registered string, except that an HTTP callback
registered without a port on `127.0.0.1`, `[::1]`, or `localhost` also matches
the same host, escaped path, and query with a decimal port from 1 to 65535.
Those host forms are distinct. All other callbacks, including loopback callbacks
registered with a port and custom schemes, require exact matching.

Secret creation and detail updates accept this JSON object:

```json
{
  "name": "Production backend",
  "description": "Used by the production API.\nRotate after deployment."
}
```

Every issued Secret requires a name, including when optional `initial_secret`
metadata is supplied during App creation. A Secret name contains 1–128 valid
UTF-8 bytes, with no surrounding whitespace, CR, or LF.
`description` is optional: omission stores the empty string; a supplied value
must be a JSON string containing at most 4096 valid UTF-8 bytes. Empty
strings, surrounding whitespace, and multiline descriptions are preserved
exactly. Supplied `null` is invalid for either field. Names may repeat; the
Secret ID identifies a particular credential.

| Method and path | Success |
| --- | --- |
| `GET /console/api/apps` | `200 {"apps":[...]}`. |
| `POST /console/api/apps` | `201 {"app":{...}}` without `initial_secret`; supplying it adds `"secret":"...","secret_id":"..."` with the one-time plaintext and its ID. |
| `GET /console/api/apps/{id}` | `200` App object. |
| `PUT /console/api/apps/{id}` | `200` replaced App object; App ID and creation time remain unchanged. |
| `DELETE /console/api/apps/{id}` | `204`, App and its Secrets deleted. |
| `GET /console/api/apps/{id}/secrets` | `200 {"secrets":[...]}` with metadata for active and revoked credentials. |
| `POST /console/api/apps/{id}/secrets` | `201 {"id":"...","name":"Production backend","description":"...","secret":"...","created_at":"..."}`. |
| `PUT /console/api/apps/{id}/secrets/{secretID}` | `200` updated Secret metadata, whether active or revoked. |
| `POST /console/api/apps/{id}/secrets/{secretID}/reset` | `201 {"id":"...","name":"Production backend","description":"...","secret":"...","created_at":"..."}` for a replacement credential. |
| `DELETE /console/api/apps/{id}/secrets/{secretID}` | `204`, credential revoked; repeating an existing revocation is idempotent. |

App objects contain `id`, configuration fields, `created_at`, and `updated_at`.
Secret metadata always contains `id`, `name`, `description`, and `created_at`,
plus `revoked_at` when revoked. Timestamp values use RFC 3339 JSON strings.
Neither metadata reads nor updates return a plaintext Secret or its verification
digest. A detail update changes only name and description: it does not reissue
or revoke the credential, change its creation or revocation timestamp, or modify
the App. Plaintext is returned only by creation or reset. Planned rotation
creates a new credential, allows the product to switch, then revokes the previous
one.
Multiple unrevoked credentials may coexist. Clients send no request body to
reset. The service atomically revokes the selected active Secret and creates a
replacement with a new ID and independently generated key. Its name and
description are copied from the selected record within that transaction. The old
ID remains in metadata as revoked; subsequent authentication with its key fails.
Other active Secrets remain valid. An authentication request admitted before
reset commits may finish under its earlier snapshot. Disabling an App blocks
authorization and retrieval; deletion also removes its credential records.

Resetting a missing or different App's Secret returns `404 not_found`. Resetting
an already revoked Secret returns `409 already_revoked`; concurrent resets of
the same ID cannot issue a second replacement. The new plaintext cannot be
retrieved after the response. If the response is lost after commit, the operator
must create another Secret and update the product; retrying the old ID does not
recover the replacement.

The Console offers optional initial Secret issuance alongside App configuration.
Skipping it creates the App directly; choosing it requires credential metadata
and displays the new value once. For later credentials the Console provides
separate creation and detail-editing forms. App Secrets has an `Active` tab for
unrevoked records and a `Disabled` tab for revoked records, with counts and
separate empty states. Opening an App selects `Active`; new issuance returns to
that tab. Both views identify credentials by name only, alongside creation time,
revocation status, and management actions. Descriptions remain available in the
detail editor; descriptions and Secret IDs are omitted from list cells. Reset
and revocation remain available only for active records. Tab selection supports
arrow keys, Home, and End and waits for owned dialogs to finish or close.

Revocation and reset confirmations identify the named credential. Reset requires
explicit confirmation that its current key stops working immediately. One-time
plaintext displays include credential metadata so the operator can save the value
with its purpose; later detail edits cannot recover it.

Invalid input returns `400 invalid_input`, unsupported content type returns
`415 invalid_content_type`, missing records return `404 not_found`, unsupported
methods return `405 method_not_allowed`, and storage failures return
`500 internal_error`. Provider availability describes deployment configuration;
an unavailable provider cannot start authentication even if listed on an App.

The Console UI serializes configuration editing, enable/disable changes, App
deletion, and Secret creation, detail updates, reset, and revocation for the same
App.
Opening an editor or confirmation reserves that App; conflicting controls remain
unavailable through completion or cancellation. A new plaintext Secret retains
ownership until the operator marks the value saved and closes the dialog. A
pending configuration update shows `Updating…`, then adopts the returned App
object before another action can start. Opening the next editor uses that latest
snapshot, so saving a name after a completed disable retains the disabled state.
Repeated submit attempts do not start a second mutation.

After a non-authentication configuration failure, the UI retains ownership while
reloading server configuration and merges only the affected App into its current
snapshot. If the reload also fails, `State unavailable` blocks new configuration
actions until an explicit Refresh succeeds. An already-open editor or delete
confirmation still owns the App and permits Retry or Cancel. A successful owned
retry may leave the unavailable marker until Refresh. A session-invalidating
`401` returns to login and discards idle drafts, while already in-flight
operations retain their owners until their handlers settle. If pending App or
Secret issuance succeeds, its one-time plaintext display remains available
through the Saved confirmation and Done action; a failed pending operation
releases its retained owner. Another request's `401` does not establish that an
already-authorized issuance failed. These controls protect one Console instance;
API callers and separate browsers still send full App replacements without
server-side version checks.

Management mutations that pass Origin, Console session, and CSRF checks
receive `X-Operation-ID`. Their completion emits a `console management operation`
log with `operation_id`, `request_id`, `action`, `actor_account_id`,
`affected_app_id`,
`phase=completed`, `outcome`, `error_category`, and HTTP `status`. Actions are
`app.create`, `app.update`, `app.delete`, `secret.create`, `secret.update`,
`secret.reset`, and `secret.revoke`.
Creation events use the generated App ID; existing-App events use a syntactically
validated App ID. Invalid input or storage failures are recorded as failed
operations. Logs exclude credentials, App display data, and Secret names and
descriptions. `actor_account_id` is the opaque platform account ID, not an
upstream identity ID or email. Authorization failures remain observable in HTTP
request logs and
do not invoke the management handler.

## Health

`GET /healthz` returns `200 {"status":"ok"}`. `GET /readyz` also verifies a
database ping and returns `503` if that fails. These endpoints do not
perform an interactive upstream login or prove provider credentials valid.
