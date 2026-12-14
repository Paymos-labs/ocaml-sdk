# Paymos OCaml SDK (`paymos`)

Official zero-dependency pure OCaml SDK for the [Paymos](https://paymos.io) custodial Merchant API v1.

Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset, accepting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) with **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only) and **45 ISO 4217 fiat currencies**. Standard incoming processing is **1.0%** per settled incoming transfer (**0.3%** on request for high-volume merchants), with **0% Paymos withdrawal commission** (disclosed subsidised network fee only).

## Why Zero External Dependencies?

`paymos` depends ONLY on `ocaml >= 4.14` and `dune >= 3.0` (`odoc` optional `{with-doc}`):

- Instant, conflict-free builds across OCaml 4.14 and OCaml 5.x on Linux, macOS, FreeBSD, and Windows.
- Zero C FFI bindings (`conf-openssl`, `conf-gmp`) or HTTP library lock-in.
- Pure OCaml **FIPS 180-4 SHA-256**, **RFC 2104 HMAC-SHA256**, **constant-time equality**, and **depth-bounded RFC 8259 JSON** codec.
- Pluggable HTTP transport signature (`Paymos.Client.request -> (Paymos.Client.response, Paymos.Client.error) result`), ready to wrap with Eio, Lwt, Cohttp, Piaf, or OCurl — and 100% deterministic in offline unit tests.

## Installation

Install from OPAM:

```sh
opam install paymos
```

Add `paymos` to your `dune` file:

```lisp
(executable
 (name main)
 (libraries paymos))
```

## Quick Start

Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) credentials share the single canonical API origin `https://api.paymos.io`.

### 1. Create a Client & Plug In Your HTTP Transport

```ocaml
let transport (req : Paymos.Client.request) =
  (* Execute req.meth against req.url with req.headers and req.body
     using Cohttp, Eio/Cohttp-eio, Piaf, or OCurl (with redirects disabled!). *)
  let _ = req in
  Error (Paymos.Client.Transport_error "Plug in your HTTP client here")

let client =
  match
    Paymos.Client.create
      ~api_key:"pk_test_your_key"
      ~api_secret:"sk_test_your_secret"
      ~transport
      ()
  with
  | Ok c -> c
  | Error err -> failwith (Paymos.Client.error_to_string err)
```

### 2. Fetch Unauthenticated Server Time (`GET /v1/time`)

```ocaml
let () =
  match Paymos.Client.get_time client with
  | Ok { server_time } -> Printf.printf "Paymos server time: %Ld\n" server_time
  | Error err -> prerr_endline (Paymos.Client.error_to_string err)
```

### 3. Create an Invoice & Validate Hosted Checkout URL

```ocaml
let invoice_req =
  Paymos.Client.make_create_invoice_request
    ~project_id:"prj_1"
    ~amount:"47.00"
    ~currency:"USD"
    ~external_order_id:"order-1001"
    ~products:
      [
        {
          Paymos.Client.title = "Studio Pro";
          description = Some "One-month access";
          quantity = 2;
          unit_amount = "24.50";
        };
      ]
    ()

let () =
  match Paymos.Client.create_invoice client invoice_req with
  | Ok inv -> (
      match inv.payment_url with
      | Some url -> (
          match Paymos.Checkout.validate_checkout_url url with
          | Ok safe_url -> Printf.printf "Redirect buyer to: %s\n" safe_url
          | Error msg -> prerr_endline ("Rejected checkout URL: " ^ msg))
      | None -> (
          match Paymos.Checkout.build_checkout_url inv.invoice_id with
          | Ok safe_url -> Printf.printf "Checkout URL: %s\n" safe_url
          | Error msg -> prerr_endline msg))
  | Error err -> prerr_endline (Paymos.Client.error_to_string err)
```

### 4. Verify `X-Webhook-Signature` & Decode Event Envelope

Always verify the signature against the exact raw HTTP body bytes before parsing JSON. See the [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify).

```ocaml
let handle_webhook ~headers ~raw_body ~webhook_secret ~previous_secret =
  match Paymos.Webhook.extract_signature_header headers with
  | Error _ -> Error "Missing or duplicate X-Webhook-Signature header"
  | Ok signature_header -> (
      match
        Paymos.Webhook.verify_and_parse
          ~raw_body
          ~signature_header
          ~secret:webhook_secret
          ?secondary_secret:previous_secret
          ~tolerance_seconds:300
          ()
      with
      | Error err -> Error err.message
      | Ok ev ->
          (match Paymos.Webhook.classify_event ev with
          | Paymos.Webhook.Invoice_event e ->
              Printf.printf "Invoice event %s (%s)\n" e.event_id e.event_type
          | Paymos.Webhook.Withdrawal_event e ->
              Printf.printf "Withdrawal event %s (%s)\n" e.event_id e.event_type
          | Paymos.Webhook.Payment_channel_deposit_event e ->
              Printf.printf "Deposit event %s (%s)\n" e.event_id e.event_type
          | Paymos.Webhook.Unknown_event e ->
              Printf.printf "Ignored future event %s (%s)\n" e.event_id e.event_type);
          Ok ev)
```

### 5. Payouts & Unified Balances (`rk_*` Key Enforced Locally)

```ocaml
let payout_client =
  Paymos.Client.create
    ~api_key:"rk_test_your_payout_key"
    ~api_secret:"sk_test_your_payout_secret"
    ~transport
    ()
```

- `Paymos.Client.get_balances` and `Paymos.Client.create_withdrawal` enforce a Payout key (`rk_live_*` or `rk_test_*`) locally before making a network call.
- `Paymos.Client.create_withdrawal` locally rejects deposit-only networks (`NEAR`, `SUI`).
- `Paymos.Client.simulate_sandbox_payment` is blocked locally for Live keys (`pk_live_*`, `rk_live_*`) and Payout keys (`rk_test_*`).

### 6. Canonical Request Signing (`Paymos.Signing`)

```ocaml
let signed =
  Paymos.Signing.sign_request
    ~api_key:"pk_test_key"
    ~api_secret:"sk_test_secret"
    ~timestamp:"1700000000"
    ~meth:"POST"
    ~path:"/v1/invoices"
    ~body:"{\"amount\":\"10.00\"}"
    ()
```

## Module Overview

| Module | Purpose |
|--------|---------|
| `Paymos.Constants` | Canonical API origin, 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), gold-backed `XAUT`, 13 deposit / 11 withdrawal networks, 45 ISO 4217 fiat currencies & precision validator, 18 canonical webhook event types |
| `Paymos.Sha256` | Pure OCaml FIPS 180-4 SHA-256 (streaming + one-shot), strict hex and RFC 4648 Base64 codecs |
| `Paymos.Hmac` | Pure OCaml RFC 2104 HMAC-SHA256 (`bytes`, `hex`, `base64`) and branchless `equal_constant_time` |
| `Paymos.Json` | Pure OCaml RFC 8259 JSON parser & serializer with strict UTF-8, surrogate pairs, 64-level depth limit, and 4 MiB payload cap |
| `Paymos.Signing` | Canonical Merchant API v1 request signing (`Authorization: HMAC-SHA256 <key>:<b64>` + `X-Request-Timestamp`) and RFC 3986 query canonicalization |
| `Paymos.Webhook` | Fail-closed `X-Webhook-Signature` parser/verifier with dual-secret rotation, replay skew protection, and typed envelope decoding |
| `Paymos.Checkout` | Hosted Checkout URL builder (`https://checkout.paymos.io/invoice/{id}`) and strict `https://*.paymos.io` validator |
| `Paymos.Problem` | RFC 9457 `ProblemDetails` parser/serializer and linear-time secret redactor (`sk_*`, `whsec_*`, `pk_*`, `rk_*`, `HMAC-SHA256`) |
| `Paymos.Client` | Pluggable-transport Merchant API v1 client with anti-SSRF origin guard, redirect rejection, key-scope enforcement, safe retries, and cursor pagination |

## Development & Testing

```sh
dune build @all
dune runtest
dune build @doc
opam lint --strict paymos.opam
```

## Documentation & Support

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs Documentation](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks) & [Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Error Codes Reference](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing) · [Terms](https://paymos.io/terms) · [Privacy](https://paymos.io/privacy)
- Support: [support@paymos.io](mailto:support@paymos.io) · Security: [security@paymos.io](mailto:security@paymos.io)

## License

MIT — see [LICENSE](LICENSE).
