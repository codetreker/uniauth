# Go product SDK

`github.com/codetreker/uniauth/sdk/go` is an independent Go 1.27.1 module with no
external dependencies. It connects confidential backends and public native clients
to UniAuth. The product owns users, account linking, authorization, pending
login state, and login sessions. Keep App Secrets on the backend.

The module is delivered in this repository. To consume the current source from
another Go module, use a local replacement pointing to your checkout:

```go
require github.com/codetreker/uniauth/sdk/go v0.0.0

replace github.com/codetreker/uniauth/sdk/go => ../uniauth/sdk/go
```

A remote `go get` version requires a published module tag; this source delivery
does not establish a registry release.

## Configure the client

```go
client, err := uniauth.New(uniauth.Config{
    BaseURL:   "https://auth.example",
    AppID:     appID,
    AppSecret: appSecret,
})
if err != nil {
    return err
}
```

`BaseURL` must be an HTTPS origin, optionally ending in `/`, without credentials,
query, fragment, or another path. `AllowLoopbackHTTP: true` permits HTTP gateway
URLs only for localhost or loopback IPs; the service must also enable local HTTP.
For a native public client, set `Public: true` and omit `AppSecret`. Public and
secret credentials are mutually exclusive. Enable the corresponding `pkce` and
`public_native` App authentication methods on the gateway. Use keyed struct
literals for SDK configuration and requests; unkeyed literals cannot accommodate
new fields.

## Discover configured providers

Use `Providers(ctx, redirectURI)` before presenting product-owned login choices:

```go
providers, err := client.Providers(ctx, "https://product.example/auth/callback")
if err != nil {
    return err
}
// Present these configured choices using product-owned login UI.
```

It returns `([]uniauth.Provider, error)` containing the current App allowlist's
intersection with the configured service registry, ordered `Microsoft`, `Google`,
`GitHub`. An empty slice is a valid result. Discovery creates no login transaction,
identity result, browser cookie, or session and does not test upstream health.
The gateway rechecks current App, provider, and callback eligibility when the
browser starts authorization.

The method validates the callback locally, preserves its exact string in JSON
`redirect_uri`, and sends one context-bound `POST /auth/providers`. Confidential
clients use HTTP Basic App ID/Secret authentication; public clients send `app_id`
in the JSON body without an Authorization header. It never follows redirects or retries.
The response is limited to 16 KiB and requires a non-null `providers` array of
unique known provider strings. Unknown response fields are tolerated; duplicate
JSON keys and missing, null, malformed, duplicate, or unknown provider entries
are protocol errors. Gateway and transport failures remain errors rather
than becoming an empty slice.

Use `Discover(ctx, redirectURI)` when the product also needs public native
Client IDs for mobile SDKs:

```go
discovery, err := client.Discover(ctx, "https://product.example/auth/callback")
if err != nil {
    return err
}
// discovery.Providers contains available providers.
// discovery.Native.Google (when non-nil) provides WebClientID and optional IOSClientID.
// discovery.Native.Microsoft (when non-nil) provides ClientID.
```

Confidential clients require a registered `redirectURI`; public clients enabled
for `public_native` may pass an empty `redirectURI`. Native entries are populated
only for providers allowed by the App when native verification is authorized for
the caller.

## Start a browser login

```go
state := uniauth.GenerateState()
// Store state as a pending login bound to the initiating browser, with expiry.
authorizationURL, err := client.AuthorizationURL(uniauth.AuthorizationRequest{
    Provider:    uniauth.GitHub,
    RedirectURI: "https://product.example/auth/callback?return=%2Faccount",
    State:       state,
})
if err != nil {
    return err
}
http.Redirect(w, r, authorizationURL, http.StatusFound)
```

`GenerateState` returns 32 random bytes in URL-safe Base64. Provider constants
are `Microsoft`, `Google`, and `GitHub`. `AuthorizationURL` validates provider,
state, and callback syntax, then preserves the callback string exactly as the
`redirect_uri` query value. It contains the App ID and never the App Secret.
The gateway checks App registration and provider availability.

Callback URLs contain 1–2048 UTF-8 bytes, exclude control characters, user
information, fragments, opaque URIs and reserved query keys `code`, `state`, and
`error`. HTTP and HTTPS callbacks require a host. Custom schemes must be
lowercase and use an authority (`myapp://auth/callback`) or an absolute path
(`com.example.app:/oauth2redirect`); built-in schemes such as `file`, `javascript`,
and `mailto` are prohibited. The gateway matches registered strings exactly,
except that a registered HTTP loopback callback without a port accepts a valid
dynamic port on the same host and exact path and query.

## Complete the callback

Parse the query with `url.ParseQuery(r.URL.RawQuery)` and handle its error before
calling `ParseCallback`. Locate the expected pending state through the product's
browser binding. Validate the callback and atomically consume that pending state
on success or failure **before calling `Retrieve`**. A separate lookup and delete
allows two callback requests to pass the check; use a transaction or equivalent
atomic claim. `ParseCallback` validates values but neither stores nor consumes
pending state.

```go
query, err := url.ParseQuery(r.URL.RawQuery)
if err != nil {
    return err
}
// ValidateAndConsume is a product-owned atomic operation, described below.
code, err := pendingLogins.ValidateAndConsume(r.Context(), browserBinding,
    func(expectedState string) (string, error) {
        return uniauth.ParseCallback(query, expectedState)
    },
)
if err != nil {
    return err
}
identity, err := client.Retrieve(r.Context(), code)
if err != nil {
    return err
}
// Resolve identity.Provider + identity.ID to a product account and create
// the product's own login session according to its account-linking policy.
```

The illustrative `pendingLogins.ValidateAndConsume` operation belongs to the
product. It verifies the browser binding and pending deadline, runs the callback
validator with the stored expected state, and consumes the pending login within
one atomic operation when callback state matches, including a provider failure.
Invalid or mismatched callback state does not claim the pending login. It rejects
a missing, expired, or already consumed login before returning a result code. `browserBinding`
comes from the product's trusted browser-session mechanism.

`ParseCallback` requires exactly one nonempty matching `state`, then exactly one
nonempty `code` or a documented `error`. State is limited to 2048 UTF-8 bytes and
code to 512; duplicate, empty, invalid UTF-8, and mixed code/error values fail.
`CallbackError.Code` is `invalid_callback`, `state_mismatch`, `provider_denied`,
`provider_failed`, or `capacity_exceeded`.

`Retrieve` makes one POST using HTTP Basic authentication and JSON. It never
follows redirects or retries, and sends no idempotency header. Results belong to
an App, expire five minutes after creation, disappear on service restart, and
are consumed before the gateway writes the response. A failed or lost response
requires a fresh login; retrying cannot recover a consumed identity.

## Public browser login with PKCE

Generate a verifier for each login and keep it with the pending state bound to
the initiating client. The SDK stores neither value. A confidential client may
also supply PKCE, using the same authorization and result methods.

```go
verifier, err := uniauth.GenerateCodeVerifier()
if err != nil {
    return err
}
state := uniauth.GenerateState()
// Atomically store state and verifier with the client binding and expiry.
authorizationURL, err := client.AuthorizationURL(uniauth.AuthorizationRequest{
    Provider:            uniauth.Google,
    RedirectURI:         "com.example.app:/oauth2redirect",
    State:               state,
    CodeChallenge:       uniauth.CodeChallengeS256(verifier),
    CodeChallengeMethod: "S256",
})
if err != nil {
    return err
}
// Open authorizationURL in the system browser.
```

Validate the callback and atomically consume the bound pending state as described
above, then call `client.ResultWithPKCE(ctx, code, verifier)` with the stored
verifier. Public clients must use this method and send `app_id`, `code` and
`code_verifier` without an Authorization header. Confidential clients use
Basic authentication and may omit the verifier for a result without PKCE.
Verifiers are 43–128 ASCII characters from letters, digits, `-`, `_`, `.`, and
`~`. The generated verifier uses 32 random bytes. Challenges use unpadded
base64url and require `S256`. A mismatched verifier does not consume an active
result; once successfully claimed, a result cannot be recovered or retried.

## Verify native provider tokens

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

`VerifyNative` accepts Google and Microsoft ID tokens of 1–8192 UTF-8 bytes,
an optional nonce of up to 512 bytes, and an optional Microsoft access token of
up to 4096 bytes. Google does not accept an access token. Empty optional values
are omitted. The gateway verifies the token and configured provider and returns
the same identity and error types as result retrieval. Confidential clients use
Basic authentication; public clients send `app_id` in JSON. Requests are sent
once without redirects or retries. Protect tokens and verifiers from logs.

## Identity and errors

Every successful identity response must include all seven gateway fields:

| Go field        | Type                         | JSON field       |
| --------------- | ---------------------------- | ---------------- |
| `Provider`      | `Provider`                   | `provider`       |
| `ID`            | `string`                     | `id`             |
| `Email`         | `*string`                    | `email`          |
| `EmailVerified` | `*bool`                      | `email_verified` |
| `Name`          | `*string`                    | `name`           |
| `AvatarURL`     | `*string`                    | `avatar_url`     |
| `Origin`        | `map[string]json.RawMessage` | `origin`         |

`Provider` must be supported, `ID` must be nonempty, and `Origin` must be an
object. `Email`, `EmailVerified`, `Name`, and `AvatarURL` may be JSON `null`,
represented by nil pointers. A non-null verification value remains a boolean
pointer, including explicit `false`; an unknown value remains nil. Non-null
string values remain exactly as received, including empty strings and whitespace.
Missing fields and incorrect types are protocol failures. The SDK performs no
normalization, fallback mapping, or support for `subject`/`sources` aliases.

Use the gateway's provider-qualified `ID` as the stable identity key. Email,
verification, display name, and avatar values are attributes; products choose
their own account-linking and permission policies.

`Origin` maps source names to `json.RawMessage`; arbitrary upstream fields, large
integers, decimal precision, arrays, nested objects, nulls, and false values
survive decoding. `Identity.RawJSON` retains the complete response bytes,
including unknown envelope fields. Provider source schemas are not validated or
filled with fallback values. The response has no fixed size cap; Microsoft photo
and avatar data and other complete sources may exceed 8 MiB.

A Microsoft login can succeed with only `Origin["id_token_claims"]` when Graph
enrichment is unavailable. The stable `msft:<oid>@<tid>` ID and all seven fields
remain present; profile pointers may be nil. Optional `profile` and `photo`
keys are omitted when their source failed or was not attempted. `photo: null`
means a confirmed Graph photo `404`, and differs from an absent key:

```go
profile, hasProfile := identity.Origin["profile"]
photo, hasPhoto := identity.Origin["photo"]
photoConfirmedAbsent := hasPhoto && string(photo) == "null"
```

The SDK accepts sparse source objects without deriving profile data. Products
choose their own persistence policy for unavailable attributes. See the
[Microsoft enrichment contract](../../docs/reference/api.md#microsoft-optional-profile-enrichment)
for mandatory authentication, source selection, and bounded enrichment.

Use `errors.As` to inspect `*APIError` (`StatusCode`, `Code`, `Message`,
`RequestID`) for valid JSON gateway failures, including future error codes.
`*ProtocolError` distinguishes unexpected HTTP status, content type, JSON,
identity/error/provider-list schema, response size, and body failures using
`Reason`. `*RequestError` retains transport and context failures. Both expose their underlying causes through
`errors.Is` and `errors.As`. Error strings omit request codes, credentials, and
response data.

The default HTTP client has a 30-second timeout. A supplied `HTTPClient` keeps
its transport, jar, and timeout; the SDK copies it and overrides redirect handling
on the copy. Its transport must honor context cancellation and must not implement
its own retries for one-time claims. The client can be shared concurrently when
the supplied transport and jar support concurrent use.

See the [API reference](../../docs/reference/api.md) for the gateway protocol.
From the repository root, `bash scripts/coverage.sh sdk/go` applies the shared
coverage policy; SDK tests and the race detector can also run inside this module.
