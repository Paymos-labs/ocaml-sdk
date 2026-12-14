# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `paymos` (`Paymos-labs/ocaml-sdk`), please report it privately to **security@paymos.io** instead of opening a public GitHub issue.

Please include:

- A clear description of the vulnerability and affected file(s)
- Minimal reproduction steps or an OCaml test case
- OCaml compiler version, Dune version, and operating system

We will acknowledge your report promptly and coordinate a fix and disclosure timeline.

## Supported Versions

| Version | Supported |
|---------|-----------|
| `1.0.x` | Yes       |

## Security Architecture & Hardening

1. **Zero External Runtime Dependencies:**
   - All cryptography (FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64) and JSON parsing (RFC 8259) are implemented in pure OCaml using only the OCaml standard library (`ocaml >= 4.14`), eliminating C FFI bindings and transitive supply-chain risk.
   - All cryptographic state is allocated per call with no shared mutable globals, making every function safe for concurrent OCaml 5 domains.

2. **Constant-Time Signature Verification & Fail-Closed Webhooks (`Paymos.Webhook`):**
   - `X-Webhook-Signature` is verified over exact raw HTTP body bytes before any UTF-8 or JSON decoding.
   - `Paymos.Hmac.equal_constant_time` performs branchless byte-by-byte comparison without early exit, and `Paymos.Webhook.verify_detailed` evaluates every `v1=` signature candidate without short-circuiting.
   - Fails closed on missing/duplicate `X-Webhook-Signature` headers, duplicate `t=` parameters, non-canonical timestamps, non-64-lowercase-hex `v1=` tokens, >16 signatures per header, or replay skew exceeding the allowed tolerance (default 300 seconds).
   - Supports dual-secret rotation via multiple `v1=` tokens and optional `~secondary_secret`.

3. **Canonical Request Signing & Local Key-Scope Guards (`Paymos.Signing`, `Paymos.Client`):**
   - Enforces the canonical Paymos Merchant API v1 signature over `{timestamp}\n{METHOD}\n{path}\n{query}\n{body_hash}` with `body_hash = ""` for body-less requests (including empty-body `POST`).
   - Enforces key scopes locally before dispatching requests: Payout routes (`GET /v1/balances`, `/v1/withdrawals`) require a Payout key (`rk_live_*` or `rk_test_*`), Payment routes reject Payout keys, and Sandbox simulation routes (`/v1/sandbox/...`) are blocked locally for Live keys and mismatched key scopes.
   - Rejects withdrawal requests targeting deposit-only networks (`NEAR`, `SUI`) locally.

4. **Anti-SSRF Origin Validation, No-Redirect Policy & Bounded Parsing:**
   - `Paymos.Client` accepts only public root `https://` DNS origins (rejecting cleartext `http://`, userinfo, IPv4/IPv6 literals, `localhost`, internal DNS suffixes, non-root paths, and control characters) and re-verifies target origin before every request.
   - Any `3xx` redirect response from a transport is immediately rejected (`Redirect_rejected`) so `Authorization` headers are never forwarded to another host.
   - `Paymos.Checkout.validate_checkout_url` strictly allowlists `https://*.paymos.io` without userinfo, ports, fragments, control characters, or embedded credentials.
   - `Paymos.Json.parse` enforces a strict nesting depth cap (default 64) and byte-size cap (default 4 MiB), rejecting trailing garbage, invalid UTF-8, lone surrogates, and non-finite numbers.
   - `Paymos.Problem.redact_secrets` masks API keys (`pk_*`, `rk_*`, `rs_*`, `sk_*`), webhook secrets (`whsec_*`), `HMAC-SHA256` authorization tokens, and `X-Webhook-Signature` digests before logging.
