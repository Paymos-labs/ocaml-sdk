# Paymos OCaml SDK

Official zero-dependency OCaml SDK for the [Paymos](https://paymos.io) non-custodial stablecoin payment API (USDT, USDC, USD1, DAI, and gold-backed XAUT across 13 blockchain networks).

## Installation

```bash
opam install paymos
```

## Quick Start

```ocaml
(* Configure Merchant API *)
let cfg = Paymos.Config.make ~environment:Production ~api_key:"pm_live_..." ()
let url = Paymos.Config.invoices_url cfg
let headers = Paymos.Config.auth_headers cfg

(* Build an invoice JSON request *)
let body =
  Paymos.Invoice.make_create_request
    ~amount:"49.00"
    ~currency:"USD"
    ~external_order_id:"ORDER-1042"
    ~description:"Annual Plan"
    ~success_url:"https://example.com/thanks"
    ()
  |> Paymos.Invoice.to_json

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
