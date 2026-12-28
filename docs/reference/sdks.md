# Product SDK Reference

The Go and JavaScript SDKs connect confidential product backends and public
clients to UniAuth's [HTTP protocol](api.md). Both build authorization URLs,
generate state and PKCE values, validate callback parameters, discover providers,
retrieve one-time results, and submit native provider tokens for verification.
Products own pending logins, users, account links, sessions, and credential
storage; the SDKs provide no Console management API.

| Package | Runtime and artifact |
| --- | --- |
| `github.com/codetreker/uniauth/sdk/go` | Standalone Go 1.27.1 module, package `uniauth`, standard library only. |
| `@codetreker/uniauth` | Node.js 24 or later, ESM JavaScript and TypeScript declarations, no runtime dependencies. |

JavaScript package metadata uses version `0.1.0`. This delivery validates local
source and packed artifacts; it does not establish an npm publication or Go
release tag. A future Go SDK release uses the nested-module tag format, such as
`sdk/go/v0.1.0`. Package-local examples live in the [Go README](../../sdk/go/README.md)
and [JavaScript README](../../sdk/js/README.md).

## Login ownership and sequence

Products can discover App-aware provider choices before starting a login.
Discovery creates no pending state or session; authorization checks current
eligibility again. For a browser login:

1. Generate an unpredictable state and store it in a pending login bound to the
   initiating browser or native client. Both state helpers use 32 cryptographically
   random bytes encoded as unpadded Base64url. For PKCE, generate a fresh verifier and store
   it securely with that pending state and expiry.
2. Build an authorization URL for the provider and registered callback. Public
   clients supply the S256 challenge; confidential clients may also use PKCE.
   Open the URL in the system browser.
3. Validate the callback against the expected state. Require a single matching
   state and exactly one nonempty `code` or recognized `error`.
4. Atomically validate and consume the pending login bound to that browser or
   client before result retrieval. This is a product operation; concurrent
   callbacks must not both reach retrieval. Consume a matching pending login for a provider-error
   callback as well.
5. Retrieve once, supplying the stored verifier for a PKCE-bound result, then
   apply product user, linking, permission, and session policy to the identity.

Callback parsing checks parameters against supplied expected state; it cannot
prove browser or client binding, consume state, or prevent a product from parsing
a callback twice. Matching the callback state alone is insufficient; validation
and pending-state consumption must be one atomic product operation. Invalid or
mismatched callbacks never reach retrieval. Results expire after five minutes,
are held in process memory, and disappear on restart. A lost, aborted, or
malformed retrieval response may follow server-side consumption. Start a fresh
login; SDKs do not retry or recover a consumed result.
Native token verification is a separate flow that returns an identity directly;
the product still owns its login and session policy.

## Client configuration and transport

Clients require a UniAuth base origin and Console-generated App ID. Confidential
clients require the product App Secret; public clients must omit it and enable
the relevant App authentication method. These are distinct from deployment
provider credentials. Keep App Secrets on the product backend; authorization
URLs never contain one. Both SDKs are intended for their stated Go and Node.js
runtimes; the JavaScript package is not a browser SDK.

| Meaning | Go `Config` | JavaScript client options |
| --- | --- | --- |
| UniAuth base origin | `BaseURL` | `baseURL` |
| Product App ID | `AppID` | `appID` |
| Confidential App Secret | `AppSecret` | `appSecret` |
| Public client mode | `Public: true` | `public: true` |
| Explicit development HTTP for gateway origin | `AllowLoopbackHTTP` | `allowLoopbackHTTP` |
| Custom request transport | `HTTPClient` | `fetch` |
| Request deadline | Default HTTP client: 30 seconds; supplied client controls its timeout. | `timeoutMs`, default 30,000 milliseconds. |

Base URLs are absolute origins without user information, query, fragment, or
application path. HTTPS is required unless loopback HTTP is explicitly enabled;
the service must also permit local HTTP. App IDs contain 1–128 UTF-8 bytes and
no colon; confidential Secrets contain 1–512 UTF-8 bytes. JavaScript rejects
lone UTF-16 surrogates, and `timeoutMs` must be an integer from 1 to 2,147,483,647.

Callbacks contain 1–2048 UTF-8 bytes and may use HTTP or HTTPS with a host, or
a permitted lowercase custom scheme with an authority or absolute path, such as
`myapp://auth/callback` or `com.example.app:/oauth2redirect`. They exclude
control characters, opaque URLs, credentials, fragments, and reserved `code`,
`state`, and `error` query parameters. The original callback string is retained.
The gateway matches registered strings exactly, except that a registered HTTP
loopback callback without a port accepts a valid dynamic port on the same host
and exact path and query; see the [API reference](api.md#applications-and-secrets).
Local validation does not establish registration or provider availability.
States contain 1–2048 UTF-8 bytes and result codes 1–512. Browser authorization
accepts `microsoft`, `google`, and `github`.

Both clients send one JSON POST per discovery, result retrieval, or native
verification. Confidential requests use HTTP Basic App ID/Secret authentication;
public requests include `app_id` in JSON without an Authorization header.
Redirects are disabled and the SDKs add no automatic retries. A supplied transport
must preserve those properties and the configured destination. Go copies a supplied
`HTTPClient`, preserving its timeout, transport, and cookie jar while disabling
redirects; clients are safe for concurrent use if those components are. JavaScript
combines an optional caller `AbortSignal` with its configured deadline.

## PKCE and native verification

A public browser authorization requires PKCE, and public result retrieval requires
the verifier. A confidential client may use PKCE too. Verifiers contain 43–128
ASCII letters, digits, `-`, `_`, `.`, or `~`; generated verifiers contain 32 random
bytes encoded as unpadded Base64url. A challenge contains 43–128 Base64url
characters and must be paired with method `S256`. Go's `CodeChallengeS256`
derives a challenge from any string without validating the verifier. A mismatched
verifier does not consume an active result. Protect verifiers and provider tokens
from logs.

Native verification accepts `google` or `microsoft`, an ID token of 1–8192
UTF-8 bytes, an optional nonce of up to 512 bytes, and an optional Microsoft
access token of up to 4096 bytes. Google does not accept an access token. Go
omits empty optional values; JavaScript requires a nonempty value when an optional
field is present. The gateway verifies the token and configured provider and
returns the same identity and error types as retrieval. Public discovery accepts
App method `pkce` or `public_native`, returning public native Client IDs only
when the caller is authorized for native verification (confidential `secret` or
public `public_native`). Public native verification requires `public_native`. See
the [API reference](api.md) for provider discovery, verification, and
authorization rules.

## Go

Import `github.com/codetreker/uniauth/sdk/go`. A confidential client uses
`uniauth.Config{BaseURL: baseURL, AppID: appID, AppSecret: appSecret}`. For a
public client, omit the Secret:

```go
client, err := uniauth.New(uniauth.Config{
    BaseURL: "https://auth.example",
    AppID:   appID,
    Public:  true,
})
if err != nil {
    return err
}
```

Use keyed struct literals for configuration and requests. Discover providers for
an exact callback before presenting product-owned choices:

```go
redirectURI := "com.example.app:/oauth2redirect"
providers, err := client.Providers(ctx, redirectURI)
if err != nil {
    return err
}
```

`Providers` returns `([]uniauth.Provider, error)` and validates the callback
locally. Its response is limited to 16 KiB and must contain a non-null array of
unique known provider strings. An empty array is valid. Unknown response fields
are tolerated, but duplicate JSON keys, malformed or missing arrays, duplicates,
and unknown providers cause `ProtocolError`. The result reflects the App
allowlist and service registry, not upstream health.

Use `Discover(ctx, redirectURI)` to retrieve both the provider list and public
native Client IDs as `(*uniauth.Discovery, error)`:

```go
discovery, err := client.Discover(ctx, redirectURI)
if err != nil {
    return err
}
// discovery.Providers lists available providers.
// discovery.Native.Google exposes WebClientID and optional IOSClientID.
// discovery.Native.Microsoft exposes ClientID.
```

Confidential clients must supply a registered `redirectURI`. A public client
with `public_native` may pass an empty `redirectURI` when the App has no browser
callbacks. `Discover` validates that `native` is a non-null JSON object and that
any present `microsoft` or `google` entries carry nonempty string Client IDs,
ignoring unknown provider keys.

Generate a verifier for each public browser login, bind it to pending state, and
open the authorization URL:

```go
verifier, err := uniauth.GenerateCodeVerifier()
if err != nil {
    return err
}
state := uniauth.GenerateState()
// Store state and verifier with the client binding and expiry.
loginURL, err := client.AuthorizationURL(uniauth.AuthorizationRequest{
    Provider:            uniauth.Google,
    RedirectURI:         redirectURI,
    State:               state,
    CodeChallenge:       uniauth.CodeChallengeS256(verifier),
    CodeChallengeMethod: "S256",
})
if err != nil {
    return err
}
```

`uniauth.ParseCallback(callbackQuery, expectedState)` accepts `url.Values` and
returns `(string, error)`. When starting from a raw query, use `url.ParseQuery`
and reject its parse error first. Validate and atomically consume pending state,
then call `client.ResultWithPKCE(ctx, code, verifier)`. A confidential client can
call `client.Retrieve(ctx, code)` for a result without PKCE, or
`ResultWithPKCE` for a PKCE-bound result. Both return `(*Identity, error)` and
respect context cancellation. `Retrieve` rejects public clients.

A native token can be verified directly:

```go
identity, err := client.VerifyNative(ctx, uniauth.NativeVerifyRequest{
    Provider: uniauth.Google,
    IDToken:  idToken,
    Nonce:    nonce,
})
if err != nil {
    return err
}
```

`Identity` exposes the server's seven-field normalized identity:

| Go field | Wire field | Go type |
| --- | --- | --- |
| `Provider` | `provider` | `Provider` |
| `ID` | `id` | `string` |
| `Email` | `email` | `*string` |
| `EmailVerified` | `email_verified` | `*bool` |
| `Name` | `name` | `*string` |
| `AvatarURL` | `avatar_url` | `*string` |
| `Origin` | `origin` | `map[string]json.RawMessage` |

All seven fields must be present in the response. The provider must be supported,
ID must be nonempty, `origin` must be an object, and profile values must have the
expected nullable types; missing or incompatible fields produce `ProtocolError`.
A JSON `null` profile value becomes a nil pointer, while `email_verified: false`
becomes a non-nil pointer to `false`. The SDK does not derive profile values from
`origin`, replace IDs, or add aliases for the previous wire shape.

`Origin` retains the complete original source object and `RawJSON` the entire
response bytes, including unknown envelope fields. Keep those raw values when
exact integer or decimal representation matters. Original fields, nulls, and
false values are preserved without projection.
Microsoft `Origin` may contain only `id_token_claims`. Optional `profile` or
`photo` keys can be absent; `photo` is explicitly `null` only after confirmed
Graph photo `404`. This remains a valid seven-field identity.

## JavaScript and TypeScript

The package exports ESM APIs. A confidential client supplies `appSecret`; a
public client uses `public: true` and omits the Secret:

```ts
import {
  codeChallengeS256,
  createClient,
  generateCodeVerifier,
  generateState,
  parseCallback,
} from "@codetreker/uniauth";

const client = createClient({ baseURL: "https://auth.example", appID, public: true });
const redirectURI = "com.example.app:/oauth2redirect";
const providers = await client.providers(redirectURI);
const state = generateState();
const verifier = generateCodeVerifier();
// Store state and verifier with the client binding and expiry.
const loginURL = client.authorizationURL({
  provider: "google",
  redirectURI,
  state,
  codeChallenge: codeChallengeS256(verifier),
  codeChallengeMethod: "S256",
});
```

`providers(redirectURI, { signal? })` accepts a response of at most 16 KiB
containing a non-null array of unique known providers; an empty array is valid.
Invalid responses throw `ProtocolError`. Discovery reflects current App and
service configuration, not upstream health; authorization checks eligibility
again.

Use `discover(redirectURI?, { signal? })` to retrieve both `providers` and typed
public `native` Client IDs (`Discovery`):

```ts
const discovery = await client.discover(redirectURI);
// discovery.providers: Provider[]
// discovery.native.google?: { webClientID: string; iosClientID?: string }
// discovery.native.microsoft?: { clientID: string }
```

Confidential clients must pass `redirectURI`; public clients with
`public_native` may omit `redirectURI`. Invalid `native` objects or empty
Client IDs throw `ProtocolError`.

`parseCallback(callbackURL.searchParams, expectedState)` accepts
`URLSearchParams` and returns a code or throws `CallbackError`. Validate and
atomically consume the bound pending login before calling
`await client.retrieve(code, { codeVerifier: verifier, signal })`. Confidential
clients may omit `codeVerifier` for results created without PKCE.

For native verification:

```ts
const identity = await client.verifyNative({
  provider: "google",
  idToken,
  nonce,
}, { signal });
```

Returned identities contain `provider`, `id`, `email`, `email_verified`, `name`,
`avatar_url`, `origin`, and the additional `rawJSON` field. The seven wire fields
are mandatory. `provider` is a supported provider, `id` is a nonempty string,
`email`, `name`, and `avatar_url` are strings or `null`, `email_verified` is a
boolean or `null`, and `origin` is an object. Missing fields or incompatible types
throw `ProtocolError`. Null values and explicit `false` remain unchanged.

These are the server's normalized values; the SDK does not derive profile data
from `origin`, invent missing fields, or return previous-shape aliases. Original
values inside `origin` remain unknown JSON values. JavaScript parsing retains
nested data, nulls, and false booleans, but JSON numbers become JavaScript numbers. Integers beyond the safe range or exact decimal
values can lose precision in that parsed view. The complete `rawJSON` string is
authoritative for numeric fidelity; preserve it or use an appropriate exact JSON
parser when the product needs that representation.

## Microsoft source availability

Microsoft code exchange and mandatory ID-token validation establish its stable
`msft:<oid>@<tid>` identity for personal and global-public-cloud organizational
accounts. The issuing tenant is part of the ID; equal object IDs or email
addresses in different tenants remain distinct identities. Current SDK
contracts need no tenant configuration or API change. Unavailable optional Graph
enrichment can leave only `id_token_claims` in `origin`, with nullable name, email, and avatar. All seven
standard fields remain mandatory. Both SDKs already accept this result without
deriving replacements or requiring provider-specific source keys.

Check optional source presence before reading it. In Go:

```go
profile, hasProfile := identity.Origin["profile"]
photo, hasPhoto := identity.Origin["photo"]
photoConfirmedAbsent := hasPhoto && string(photo) == "null"
```

In JavaScript or TypeScript:

```ts
const hasProfile = Object.hasOwn(identity.origin, "profile");
const hasPhoto = Object.hasOwn(identity.origin, "photo");
const photoConfirmedAbsent = hasPhoto && identity.origin.photo === null;
```

An absent photo key means unavailable or unattempted enrichment; explicit
`photo: null` means Graph confirmed absence. Accepted source objects remain
complete, including unknown fields, nulls, and false values. The SDK does not
merge historical personal attributes, and products own their own persistence
and account policy. The
[API enrichment contract](api.md#microsoft-optional-profile-enrichment) owns
timing, fatal authentication failures, and source selection.

## Errors and one-time transport

Rejected client or authorization input produces an ordinary Go error or JavaScript
`TypeError` before a request. Discovery, result-verifier, and native-verification
input validation also fail before making a request. Callback validation uses
`CallbackError` instead.

Go exposes `*APIError` with `StatusCode`, `Code`, `Message`, and `RequestID`.
Use `errors.As` to distinguish it from `*ProtocolError`, which has `StatusCode`,
`RequestID`, `Reason`, and `Cause`. `*RequestError` wraps request/context failures
and retains `Cause`; both wrapped error types support `errors.Is` and `errors.As`
through `Unwrap`. A response-body failure is a `ProtocolError` with reason
`response_body` and its original cause. Ordinary error formatting omits identity
payloads and request credentials.

JavaScript exports `APIError` with `status`, `code`, `message`, and `requestID`,
and `ProtocolError` with `status`, `message`, and `requestID`. An absent request
ID is `null` in JavaScript and an empty string in Go. Fetch and body-read failures
remain the original thrown transport error. Both packages expose `CallbackError`, with
Go field `Code` and JavaScript field `code` equal to `invalid_callback`,
`state_mismatch`, `provider_denied`, `provider_failed`, or `capacity_exceeded`.

| Failure | SDK result |
| --- | --- |
| Invalid client configuration, authorization, discovery, result-verifier, or native-verification input | Explicit validation error before sending a request. |
| Invalid callback parameters or state | Typed callback validation error. |
| Valid provider callback carrying `error` | Typed provider callback error preserving the category. |
| Structured non-success UniAuth response | `APIError` carrying HTTP status, error code, message, and request ID. |
| Malformed success/error JSON, identity envelope, or provider-discovery schema | `ProtocolError`. |
| Network, deadline, cancellation, or response-body failure | Original transport cause remains available. |

The request ID comes from `X-Request-ID` when supplied by UniAuth and supports
server log correlation. For result retrieval, error classification does not reveal
whether a network failure happened before or after server consumption. Parsing a successful reply
can also fail after the result was removed. The product must initiate a new
login rather than add a retry around retrieval.

## Local package use and validation

For a Go consumer using a local checkout, add a module replacement for the
standalone SDK module pointing to that checkout's `sdk/go/` directory. The client
does not import gateway `internal/` packages or require the gateway executable.

For JavaScript, build `sdk/js/`, pack it as a tarball, and install the tarball in
the consumer. The package export resolves emitted `dist/index.js` and
`dist/index.d.ts`. Use a bare `@codetreker/uniauth` import, rather than importing
repository TypeScript source. That checks the code and declaration files actually
present in the distributable artifact.

Repository gates validate standalone Go coverage and external Go imports, and
JavaScript runtime behavior, exported declarations, and packed bare imports.
The temporary consumer installs only the SDK tarball; its declaration check uses
the pinned compiler and Node ambient types from frozen SDK setup. SDK imports
resolve to the installed artifact without source aliases or registry metadata.
Integration tests run both clients against the actual Go authentication handler,
SQLite App registry, and browser-bound provider callback using a fixture provider.
They check wrong credentials and App ownership without consumption, one-time
replay rejection, concurrent claims, expiry, and complete raw identity sources.
See the [original SDK task receipt](../tasks/2026-10-13-product-sdks.md) and
[current SDK/main integration receipt](../tasks/2026-10-13-sdk-main-integration.md)
for their respective observed results.
Local checks do not prove a registry release or a live third-party login.
