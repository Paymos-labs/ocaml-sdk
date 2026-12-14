(lang dune 3.0)

(name paymos)

(version 1.0.0)

(generate_opam_files false)

(source
 (github Paymos-labs/ocaml-sdk))

(license MIT)

(authors "Paymos Labs")

(maintainers "Alex Volkov <alex@paymos.io>")

(homepage "https://paymos.io")

(documentation "https://paymos.io/docs/server-sdks")

(bug_reports "https://github.com/Paymos-labs/ocaml-sdk/issues")

(package
 (name paymos)
 (synopsis "Official zero-dependency OCaml SDK for Paymos Merchant API v1")
 (description
  "Zero-dependency pure OCaml SDK for the Paymos custodial Merchant API v1: FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256 canonical request signing, constant-time X-Webhook-Signature verification with dual-secret rotation and replay protection, depth-bounded RFC 8259 JSON codec, Hosted Checkout URL validation, RFC 9457 ProblemDetails with secret redaction, and a pluggable-transport Merchant API v1 client covering 4 stablecoins (USDT, USDC, USD1, DAI), gold-backed XAUT, 13 deposit networks (11 withdrawal networks), and 45 ISO 4217 fiat currencies.")
 (depends
  (ocaml (>= 4.14))
  (dune (>= 3.0))
  (odoc :with-doc))
 (tags (payments crypto stablecoin webhooks hmac fintech paymos)))
