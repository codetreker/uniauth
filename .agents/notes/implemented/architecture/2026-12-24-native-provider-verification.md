# Agent Note: Native Provider Token Verification

Status: implemented

## Problem

Native applications can receive identity tokens directly from their provider SDKs.
A gateway accepting those tokens must bind them to configured clients and preserve
identity provenance while separating invalid tokens from upstream key failures.

## Decision

Google and Microsoft provide a native verification interface using RS256, fixed
provider issuers and trusted key endpoints. Each accepts the deployment's primary
Client ID and its explicitly configured native Client IDs. Audience, authorized
party, token times, subject and nonce are checked before identity publication.
Google accepts its two documented issuer spellings and maps verified claims directly.
Microsoft native verification requires the personal-account tenant and uses the
consumers key endpoint; the [browser-flow decision](2026-11-17-microsoft-public-cloud-tenants.md)
continues to cover organizational accounts and the common key endpoint. Microsoft
optionally checks the access-token hash and applies the existing shared Graph
profile and photo budget. Identity sources retain the verified claims and any
accepted enrichment in the standard seven-field envelope.

A token validation failure is distinguishable from a key fetch or transport
failure, with the original upstream cause retained. The provider interface does
not itself expose an HTTP endpoint or manage App authentication.

## Alternatives

**Use the ordinary browser exchange.** Native SDKs issue tokens directly and
cannot supply the browser authorization code required by that flow.

**Treat every verification error as an invalid token.** Key endpoint outages
would appear to callers as invalid credentials and lose the upstream failure.

## Consequences

Deployments can configure multiple native audiences without storing product users
or sessions. Native Microsoft verification is limited to personal accounts; the
browser flow continues to support organizational accounts. Key rotation and
upstream availability remain necessary for verification. The HTTP integration
and client APIs are separate delivery work.
