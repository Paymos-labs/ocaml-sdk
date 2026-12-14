let sdk_version = "1.0.0"
let default_user_agent = "paymos-ocaml/" ^ sdk_version

let api_base_url = "https://api.paymos.io"
let checkout_base_url = "https://checkout.paymos.io"
let dashboard_base_url = "https://app.paymos.io"

let default_webhook_tolerance_seconds = 300
let min_webhook_tolerance_seconds = 0
let max_webhook_tolerance_seconds = 86400
let max_unix_timestamp = 999_999_999_999L

let default_max_retries = 2
let default_base_delay_ms = 150
let max_retry_delay_ms = 30_000
let default_timeout_ms = 30_000
let max_timeout_ms = 2_147_000
let default_max_pages = 100
let max_json_depth = 64
let max_json_bytes = 4 * 1024 * 1024
let default_max_response_bytes = 4 * 1024 * 1024

let header_authorization = "Authorization"
let header_request_timestamp = "X-Request-Timestamp"
let header_webhook_signature = "X-Webhook-Signature"
let header_webhook_timestamp = "X-Webhook-Timestamp"
let header_webhook_id = "X-Webhook-Id"

(* Canonical assets: 4 stablecoins + 1 separately tracked gold-backed asset (XAUT). *)
let stablecoins = [ "USDT"; "USDC"; "USD1"; "DAI" ]
let gold_backed_assets = [ "XAUT" ]
let accepted_crypto_assets = stablecoins @ gold_backed_assets

let is_stablecoin code = List.mem code stablecoins
let is_gold_backed_asset code = List.mem code gold_backed_assets
let is_accepted_crypto_asset code = List.mem code accepted_crypto_assets

let crypto_asset_decimals = function
  | "USDT" | "USDC" | "USD1" | "DAI" -> Some 2
  | "XAUT" -> Some 6
  | _ -> None

(* Canonical mainnet networks: 13 deposit networks, 11 withdrawal networks (NEAR and SUI are deposit-only). *)
let deposit_only_networks = [ "NEAR"; "SUI" ]

let deposit_networks =
  [
    "TRC20";
    "ERC20";
    "BEP20";
    "POLYGON";
    "ARBITRUM";
    "OPTIMISM";
    "BASE";
    "TON";
    "AVAX";
    "SOL";
    "NEAR";
    "SUI";
    "PLASMA";
  ]

let withdrawal_networks =
  [
    "TRC20";
    "ERC20";
    "BEP20";
    "POLYGON";
    "ARBITRUM";
    "OPTIMISM";
    "BASE";
    "TON";
    "AVAX";
    "SOL";
    "PLASMA";
  ]

let is_deposit_network net = List.mem net deposit_networks
let is_withdrawal_network net = List.mem net withdrawal_networks
let is_deposit_only_network net = List.mem net deposit_only_networks

let token_deposit_networks = function
  | "USDT" ->
      [
        "TRC20";
        "ERC20";
        "BEP20";
        "POLYGON";
        "ARBITRUM";
        "OPTIMISM";
        "TON";
        "AVAX";
        "SOL";
        "NEAR";
        "PLASMA";
      ]
  | "USDC" ->
      [
        "ERC20";
        "BEP20";
        "POLYGON";
        "ARBITRUM";
        "OPTIMISM";
        "BASE";
        "AVAX";
        "SOL";
        "NEAR";
        "SUI";
      ]
  | "XAUT" -> [ "ERC20" ]
  | "DAI" -> [ "ERC20" ]
  | "USD1" -> [ "ERC20"; "SOL" ]
  | _ -> []

let token_withdrawal_networks asset =
  List.filter is_withdrawal_network (token_deposit_networks asset)

let is_supported_deposit_pair ~currency ~network =
  List.mem network (token_deposit_networks currency)

let is_supported_withdrawal_pair ~currency ~network =
  List.mem network (token_withdrawal_networks currency)

(* Canonical 45 ISO 4217 fiat currencies mapped to exact minor-unit decimal precision. *)
let fiat_currencies : (string * int) list =
  [
    (* 0-decimal currencies (4) *)
    ("JPY", 0);
    ("KRW", 0);
    ("VND", 0);
    ("CLP", 0);
    (* 3-decimal currencies (2) *)
    ("BHD", 3);
    ("KWD", 3);
    (* 2-decimal currencies (39) *)
    ("USD", 2);
    ("EUR", 2);
    ("GBP", 2);
    ("CHF", 2);
    ("CAD", 2);
    ("AUD", 2);
    ("NZD", 2);
    ("PLN", 2);
    ("CZK", 2);
    ("DKK", 2);
    ("SEK", 2);
    ("NOK", 2);
    ("HUF", 2);
    ("RUB", 2);
    ("UAH", 2);
    ("GEL", 2);
    ("CNY", 2);
    ("HKD", 2);
    ("INR", 2);
    ("IDR", 2);
    ("MYR", 2);
    ("PHP", 2);
    ("THB", 2);
    ("PKR", 2);
    ("SGD", 2);
    ("BDT", 2);
    ("LKR", 2);
    ("MMK", 2);
    ("TWD", 2);
    ("BRL", 2);
    ("MXN", 2);
    ("ARS", 2);
    ("BMD", 2);
    ("TRY", 2);
    ("AED", 2);
    ("ILS", 2);
    ("NGN", 2);
    ("ZAR", 2);
    ("SAR", 2);
  ]

let fiat_currency_codes = List.map fst fiat_currencies

let fiat_minor_units code = List.assoc_opt code fiat_currencies

let is_fiat_currency code = Option.is_some (fiat_minor_units code)

let currency_invoice_decimals code =
  match fiat_minor_units code with
  | Some d -> Some d
  | None -> crypto_asset_decimals code

let is_ascii_digit c = c >= '0' && c <= '9'

let all_ascii_digits s =
  let len = String.length s in
  let rec loop i =
    if i >= len then true
    else if is_ascii_digit s.[i] then loop (i + 1)
    else false
  in
  len > 0 && loop 0

let has_nonzero_digit s =
  let len = String.length s in
  let rec loop i =
    if i >= len then false
    else
      let c = s.[i] in
      if c >= '1' && c <= '9' then true else loop (i + 1)
  in
  loop 0

let validate_decimal_string ?(allow_zero = false) ?(max_decimals = 18) amount =
  if max_decimals < 0 || max_decimals > 18 then
    Error "max_decimals must be between 0 and 18"
  else if amount = "" then Error "amount must be a non-empty decimal string"
  else
    let parts = String.split_on_char '.' amount in
    let valid_int int_part =
      let len = String.length int_part in
      if len = 0 || len > 20 || not (all_ascii_digits int_part) then false
      else if len > 1 && int_part.[0] = '0' then false
      else true
    in
    match parts with
    | [ int_part ] ->
        if not (valid_int int_part) then
          Error "amount must be a canonical decimal string without whitespace, sign, or leading zeros"
        else if (not allow_zero) && not (has_nonzero_digit int_part) then
          Error "amount must be strictly greater than zero"
        else Ok ()
    | [ int_part; frac_part ] ->
        let flen = String.length frac_part in
        if not (valid_int int_part) then
          Error "amount has an invalid integer part"
        else if flen = 0 || not (all_ascii_digits frac_part) then
          Error "amount has an invalid fractional part"
        else if max_decimals = 0 then
          Error "currency does not allow fractional minor units"
        else if flen > max_decimals then
          Error
            (Printf.sprintf "amount exceeds maximum decimal precision of %d"
               max_decimals)
        else if
          (not allow_zero)
          && (not (has_nonzero_digit int_part))
          && not (has_nonzero_digit frac_part)
        then Error "amount must be strictly greater than zero"
        else Ok ()
    | _ -> Error "amount must contain at most one decimal point"

let validate_fiat_amount ~currency ~amount =
  match fiat_minor_units currency with
  | None -> Error (Printf.sprintf "unsupported ISO 4217 fiat currency: %s" currency)
  | Some minor_units ->
      validate_decimal_string ~allow_zero:false ~max_decimals:minor_units amount

let validate_invoice_amount ~currency ~amount =
  match currency_invoice_decimals currency with
  | None -> Error (Printf.sprintf "unsupported Paymos currency: %s" currency)
  | Some precision ->
      validate_decimal_string ~allow_zero:false ~max_decimals:precision amount

(* All 18 canonical Paymos webhook event types. *)
let invoice_webhook_event_types =
  [
    "invoice.awaiting_payment";
    "invoice.confirming";
    "invoice.underpaid_waiting";
    "invoice.paid";
    "invoice.paid_over";
    "invoice.underpaid";
    "invoice.expired";
    "invoice.cancelled";
    "invoice.paid_late";
  ]

let withdrawal_webhook_event_types =
  [
    "withdrawal.created";
    "withdrawal.processing";
    "withdrawal.completed";
    "withdrawal.failed";
    "withdrawal.cancelled";
    "withdrawal.completion_rewound";
  ]

let payment_channel_webhook_event_types =
  [
    "payment_channel.deposit.confirming";
    "payment_channel.deposit.confirmed";
    "payment_channel.deposit.reorged";
  ]

let webhook_event_types =
  invoice_webhook_event_types
  @ withdrawal_webhook_event_types
  @ payment_channel_webhook_event_types

let terminal_webhook_event_types =
  [
    "invoice.paid";
    "invoice.paid_over";
    "invoice.underpaid";
    "invoice.expired";
    "invoice.cancelled";
    "withdrawal.completed";
    "withdrawal.failed";
    "withdrawal.cancelled";
    "payment_channel.deposit.confirmed";
  ]

let is_known_webhook_event_type event_type =
  List.mem event_type webhook_event_types

let is_terminal_webhook_event_type event_type =
  List.mem event_type terminal_webhook_event_types
