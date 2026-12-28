# Agent Note: App Native Login

Status: implemented

## Problem

A product can have a confidential backend and native clients that cannot keep a
shared Secret. Native clients also receive provider tokens directly or return
from a system browser through an operating-system callback. A single App needs
to support those clients without transferring product account or session
ownership to the gateway.

## Decision

Each App has a nonempty set of `secret`, `pkce`, and `public_native` methods.
Owners configure these in the Console. Existing Apps and omitted API fields use
`secret`; the protected Console App remains confidential. Browser methods require
a callback, while a native-only App can omit callbacks.

Public browser clients use S256 PKCE and a one-time App-bound result. Custom
schemes match exactly; an HTTP loopback registration without a port permits a
runtime port only on the same host, escaped path, and query. The
[public browser handover decision](../architecture/2026-12-24-public-browser-handover.md)
retains the atomic consumption and callback rationale. Go and JavaScript SDKs
now support these public flows and the Console exposes the methods, superseding
that note's delivery-stage limitations and the confidential-only SDK restriction
in the [product SDK decision](2026-10-13-product-sdks.md).

`POST /auth/native` accepts a Google or Microsoft provider ID token and returns
the standard identity directly. An enabled App authenticates with a Secret or
uses its App ID with `public_native`. The provider must be configured and allowed
by the App. The [native verification decision](../architecture/2026-12-24-native-provider-verification.md)
retains token verification and provider-specific boundaries; HTTP and SDK access
are now delivered. Products own nonce context, users, links, and sessions.

Deployment configuration follows the selected plan A: additional Google and
Microsoft native Client IDs (`UNIAUTH_GOOGLE_IOS_CLIENT_ID`,
`UNIAUTH_MICROSOFT_NATIVE_CLIENT_ID`, and the `_NATIVE_CLIENT_IDS` lists)
require their corresponding primary provider Client ID and Secret. Verification
accepts the primary ID, any configured role-specific native Client ID, and the
additional IDs as one deduplicated deployment-wide audience set, and
`POST /auth/providers` publishes the public native Client IDs (`native`) from
that same configuration to callers authorized for native verification
(confidential `secret` or public `public_native`). Public `public_native` Apps
may call `POST /auth/providers` without `redirect_uri`. Empty list entries,
surrounding whitespace, and duplicate additional IDs fail startup. The
[API](../../../../docs/reference/api.md)
and [configuration](../../../../docs/reference/configuration.md) references own
the observable request and deployment contracts.

## Alternatives

**Mutually exclusive `client_type`.** A single type cannot represent a product
with both a confidential backend and public native clients without separate App
registrations. Composable methods retain the separate authentication boundaries
while allowing one App to serve both.

**Exact matching for every callback.** A fixed loopback port can be unavailable
when a native client starts. The constrained dynamic-port rule permits an
operating-system-selected port without accepting a different registered host,
path, or query.

## Consequences

Owners can combine browser and native authentication for one product, but must
choose only the methods they intend to expose. Public App IDs do not authenticate
the caller; PKCE binds a browser result to its verifier and native verification
validates provider tokens. Product state and nonce handling remain essential.

A native audience is shared across the deployment rather than scoped to an
individual App. Deployments must configure and protect provider registrations
accordingly. Microsoft native verification accepts personal accounts; its browser
flow also supports global-public-cloud organizational accounts. Native ID lists
cannot independently enable a provider without its main credential pair.
