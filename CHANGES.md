## 1.0.0 (2026-12-14)

- Initial release of the official zero-dependency OCaml SDK (`paymos`) for the Paymos custodial Merchant API v1.
- Added pure OCaml FIPS 180-4 SHA-256 (`Paymos.Sha256`) and RFC 2104 HMAC-SHA256 (`Paymos.Hmac`) with branchless constant-time comparison (`equal_constant_time`).
- Added depth-bounded (max depth 64, max 4 MiB) RFC 8259 JSON parser and serializer (`Paymos.Json`) with strict UTF-8 and surrogate-pair handling.
- Added canonical Merchant API v1 request signing (`Paymos.Signing`) with RFC 3986 query canonicalization, leading-`?` handling, and empty-body rules verified against the 20/20 Paymos SDK conformance suite.
- Added fail-closed `X-Webhook-Signature` parser, verifier, dual-secret rotation support, replay window protection, and typed webhook envelope decoder (`Paymos.Webhook`).
- Added Hosted Checkout URL builder and strict `https://*.paymos.io` validator (`Paymos.Checkout`).
- Added RFC 9457 `ProblemDetails` parser/serializer and linear-time credential redactor (`Paymos.Problem`).
- Added canonical Paymos catalog (`Paymos.Constants`): 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), gold-backed `XAUT`, 13 mainnet deposit networks (`11` withdrawal networks; `NEAR` and `SUI` deposit-only), 45 ISO 4217 fiat currencies with exact minor-unit validation, and all 18 canonical webhook event types.
- Added pluggable-transport Merchant API v1 client (`Paymos.Client`) covering system time (`GET /v1/time`), invoices, sandbox simulation (blocked locally for Live and Payout keys), balances and withdrawals (Payout `rk_*` key enforced locally), refunds, and payment channels/deposits, with anti-SSRF origin validation, redirect rejection, bounded response reads, safe retries, and cursor pagination.
