# Agent Note: Public Browser Handover

Status: implemented

## Problem

Native applications and command-line clients cannot safely hold a shared App
Secret. Their system-browser callbacks can use custom URI schemes or a loopback
listener whose port is selected at runtime. The confidential-only browser
protocol and exact callback matching prevent these clients from using the
existing one-time identity handover.

## Decision

An App may enable `secret`, `pkce`, or both for browser login. A public client
uses an S256 challenge at authorization and supplies its verifier with the App ID
and result code. The challenge is bound to the transaction and the result.
Result ownership, expiry, verifier comparison, and consumption occur atomically;
a wrong verifier leaves the live result available to its rightful claimant.
A result without a challenge requires Secret authentication. Secret-authenticated
clients can also bind a challenge and must supply its verifier at retrieval.
Provider discovery uses an App ID without a Secret when the App enables `pkce`.
Neither public discovery nor PKCE establishes a product session: the product
still validates and consumes its browser-bound pending state.

Registered HTTP loopback callbacks without a port accept the same host, path,
and query with a dynamically selected port. Other callbacks, including custom
schemes and loopback registrations with explicit ports, remain exact matches.
The callback retains the actual approved URI. These rules partially supersede the
[registration options decision](../feature/2026-10-22-app-registration-options.md)
and the confidential-only discovery and handover decisions in
[provider discovery](../feature/2026-10-22-app-provider-discovery.md) and
[gateway ownership](2026-10-12-authentication-gateway.md). Those decisions
retain their other responsibilities and rationale.

The [API reference](../../../../docs/reference/api.md) defines request formats,
callback syntax, matching, and errors; the
[blueprint](../../../../docs/blueprint/README.md) owns the architecture. The
current product SDKs remain confidential-backend clients and the Console UI does
not yet expose authentication methods.

## Alternatives

**Confidential backend only.** Requiring every product to authenticate with a
Secret preserves the previous protocol, but a distributed native application
cannot keep that shared Secret confidential. S256 binds a public flow to the
client's verifier without distributing a Secret.

**Exact callback matching for every URI.** Exact matching provides a narrow
registration rule but requires a fixed loopback port, which may be unavailable
when a native client starts. Restricting dynamic ports to the same registered
loopback host, path, and query supports an ephemeral listener without a general
wildcard.

## Consequences

Public and confidential clients share the same five-minute, in-memory, one-time
identity result. Challenge and verifier checks add bounded transient data and
validation; wrong verifiers do not destroy valid results. Callback interception
still requires products to manage state and PKCE verifiers safely. Restarts and
lost responses retain the existing fresh-login requirement. SDK support for
public flows and Console UI editing of authentication methods remain separate
work; the current UI resets omitted methods to `secret` on replacement.
