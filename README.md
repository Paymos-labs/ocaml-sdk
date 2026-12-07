# Paymos OCaml SDK

Official zero-dependency OCaml SDK for the [Paymos](https://paymos.io) crypto payment gateway API — accept 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across 13 mainnet networks for deposits (11 networks for withdrawals; NEAR and Sui are deposit-only).

## Installation

```bash
opam install paymos
```

## Quick Start

```ocaml
(* Configure Merchant API — Sandbox pk_test_... and Production pk_live_... share https://api.paymos.io *)
let cfg = Paymos.Config.make ~api_key:"pk_live_..." ~api_secret:"sk_live_..." ()
let url = Paymos.Config.invoices_url cfg

(* Build a canonical invoice JSON request *)
let body =
  Paymos.Invoice.make_create_request
    ~project_id:"prj_001"
    ~amount:"49.00"
    ~currency:"USD"
    ~external_order_id:"ORDER-1042"
    ~network:"TRC20"
    ()
  |> Paymos.Invoice.to_json

(* Sign the request with X-Request-Timestamp + Authorization: HMAC-SHA256 ... *)
let headers =
  Paymos.Config.signed_headers cfg
    ~timestamp:(Int64.to_string (Int64.of_float (Unix.time ())))
    ~method_:"POST"
    ~path:"/v1/invoices"
    ~body
    ()

(* Verify incoming Paymos X-Webhook-Signature headers *)
let is_valid =
  Paymos.Webhook.verify
    ~raw_body
    ~signature_header
    ~secret:"whsec_..."
    ()
```

## Documentation & Links

- [Paymos Website](https://paymos.io)
- [Server SDKs Documentation](https://paymos.io/docs/server-sdks)
- [API Overview](https://paymos.io/docs/overview)

## License

MIT — see [LICENSE](LICENSE).
