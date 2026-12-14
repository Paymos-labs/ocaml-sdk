(** Official zero-dependency pure OCaml SDK for the Paymos custodial Merchant API v1.

    Paymos is a custodial crypto payment processor with unified double-entry
    merchant balances per asset, accepting 4 stablecoins ([USDT], [USDC], [USD1],
    [DAI]) and gold-backed [XAUT] across 13 mainnet deposit networks (11 withdrawal
    networks; [NEAR] and [SUI] are deposit-only) and 45 ISO 4217 fiat currencies.

    Both Production ([pk_live_*] / [rk_live_*]) and Sandbox ([pk_test_*] / [rk_test_*])
    credentials share the single canonical API origin [https://api.paymos.io].

    All cryptography (FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256) and JSON parsing
    (RFC 8259) are implemented in pure OCaml with zero external runtime dependencies
    and no shared mutable state, making every module safe for OCaml 5 multicore domains.

    @see <https://paymos.io/docs/server-sdks> Paymos Server SDKs documentation
    @see <https://paymos.io/docs/webhooks/verify> Paymos Webhook Verification Guide *)

val version : string
(** Semantic version of the Paymos OCaml SDK (["1.0.0"]). *)

(** {1 Canonical Constants & Asset / Currency / Network Catalog} *)

module Constants : sig
  val sdk_version : string
  (** SDK version string (["1.0.0"]). *)

  val default_user_agent : string
  (** Default [User-Agent] header value (["paymos-ocaml/1.0.0"]). *)

  val api_base_url : string
  (** Single canonical Paymos Merchant API v1 origin (["https://api.paymos.io"]),
      shared by Production and Sandbox credentials. *)

  val checkout_base_url : string
  (** Canonical Hosted Checkout origin (["https://checkout.paymos.io"]). *)

  val dashboard_base_url : string
  (** Canonical Merchant Dashboard origin (["https://app.paymos.io"]). *)

  val default_webhook_tolerance_seconds : int
  (** Default webhook replay skew tolerance in seconds ([300]). *)

  val min_webhook_tolerance_seconds : int
  (** Minimum allowed webhook replay tolerance in seconds ([0]). *)

  val max_webhook_tolerance_seconds : int
  (** Maximum allowed webhook replay tolerance in seconds ([86400]). *)

  val max_unix_timestamp : int64
  (** Upper bound for canonical positive Unix timestamps ([999_999_999_999L]). *)

  val default_max_retries : int
  (** Default maximum retry count ([2]). *)

  val default_base_delay_ms : int
  (** Default exponential backoff base delay in milliseconds ([150]). *)

  val max_retry_delay_ms : int
  (** Upper cap on retry delay in milliseconds ([30_000]). *)

  val default_timeout_ms : int
  (** Default per-request timeout hint passed to transports ([30_000]). *)

  val max_timeout_ms : int
  (** Maximum allowed per-request timeout in milliseconds ([2_147_000]). *)

  val default_max_pages : int
  (** Default maximum number of pages traversed by {!Client.paginate} ([100]). *)

  val max_json_depth : int
  (** Maximum allowed JSON nesting depth ([64]). *)

  val max_json_bytes : int
  (** Maximum allowed JSON payload size in bytes (4 MiB, [4_194_304]). *)

  val default_max_response_bytes : int
  (** Default HTTP response body size cap in bytes (4 MiB, [4_194_304]). *)

  val header_authorization : string
  (** ["Authorization"] *)

  val header_request_timestamp : string
  (** ["X-Request-Timestamp"] *)

  val header_webhook_signature : string
  (** ["X-Webhook-Signature"] *)

  val header_webhook_timestamp : string
  (** ["X-Webhook-Timestamp"] *)

  val header_webhook_id : string
  (** ["X-Webhook-Id"] *)

  val stablecoins : string list
  (** The 4 canonical Paymos stablecoins: [["USDT"; "USDC"; "USD1"; "DAI"]].
      Gold-backed [XAUT] is tracked separately in {!gold_backed_assets}. *)

  val gold_backed_assets : string list
  (** The 1 canonical gold-backed asset: [["XAUT"]]. *)

  val accepted_crypto_assets : string list
  (** All 5 accepted crypto assets: 4 stablecoins plus gold-backed [XAUT]. *)

  val is_stablecoin : string -> bool
  (** [is_stablecoin code] is [true] iff [code] is one of the 4 canonical
      stablecoins ([USDT], [USDC], [USD1], [DAI]). Returns [false] for [XAUT]. *)

  val is_gold_backed_asset : string -> bool
  (** [is_gold_backed_asset code] is [true] iff [code = "XAUT"]. *)

  val is_accepted_crypto_asset : string -> bool
  (** [is_accepted_crypto_asset code] is [true] iff [code] is one of the 5
      accepted Paymos crypto assets. *)

  val crypto_asset_decimals : string -> int option
  (** Invoice decimal precision for a canonical crypto asset: [Some 2] for
      [USDT]/[USDC]/[USD1]/[DAI], [Some 6] for [XAUT], [None] otherwise. *)

  val deposit_only_networks : string list
  (** Networks supported for deposits only and rejected for withdrawals:
      [["NEAR"; "SUI"]]. *)

  val deposit_networks : string list
  (** All 13 canonical mainnet deposit networks. *)

  val withdrawal_networks : string list
  (** All 11 canonical mainnet withdrawal networks (excludes [NEAR] and [SUI]). *)

  val is_deposit_network : string -> bool
  (** [is_deposit_network net] is [true] iff [net] is one of the 13 deposit networks. *)

  val is_withdrawal_network : string -> bool
  (** [is_withdrawal_network net] is [true] iff [net] is one of the 11 withdrawal networks. *)

  val is_deposit_only_network : string -> bool
  (** [is_deposit_only_network net] is [true] iff [net] is ["NEAR"] or ["SUI"]. *)

  val token_deposit_networks : string -> string list
  (** Canonical mainnet deposit networks enabled for a given asset symbol. *)

  val token_withdrawal_networks : string -> string list
  (** Canonical mainnet withdrawal networks enabled for a given asset symbol. *)

  val is_supported_deposit_pair : currency:string -> network:string -> bool
  (** [true] iff [(currency, network)] is a valid Paymos deposit token/network pair. *)

  val is_supported_withdrawal_pair : currency:string -> network:string -> bool
  (** [true] iff [(currency, network)] is a valid Paymos withdrawal token/network pair. *)

  val fiat_currencies : (string * int) list
  (** All 45 canonical ISO 4217 fiat currencies paired with their exact minor-unit
      decimal precision ([0] for [JPY], [KRW], [VND], [CLP]; [3] for [BHD], [KWD];
      [2] for the remaining 39 currencies). *)

  val fiat_currency_codes : string list
  (** The 45 canonical ISO 4217 fiat currency codes. *)

  val fiat_minor_units : string -> int option
  (** Exact ISO 4217 minor-unit precision ([0], [2], or [3]) for a supported fiat code. *)

  val is_fiat_currency : string -> bool
  (** [true] iff [code] is one of the 45 supported ISO 4217 fiat currencies. *)

  val currency_invoice_decimals : string -> int option
  (** Allowed invoice decimal precision for any supported fiat or crypto currency. *)

  val validate_decimal_string :
    ?allow_zero:bool -> ?max_decimals:int -> string -> (unit, string) result
  (** Validate a canonical unsigned dot-decimal string (1..20 integer digits,
      no leading zeros except ["0"], no whitespace or sign, up to [max_decimals]
      fractional digits; strictly positive unless [allow_zero = true]). *)

  val validate_fiat_amount :
    currency:string -> amount:string -> (unit, string) result
  (** Validate a strictly positive decimal amount against one of the 45 supported
      ISO 4217 fiat currencies and its exact minor-unit precision. *)

  val validate_invoice_amount :
    currency:string -> amount:string -> (unit, string) result
  (** Validate a strictly positive invoice amount against any supported Paymos
      fiat currency or crypto asset and its exact invoice decimal precision. *)

  val invoice_webhook_event_types : string list
  (** The 9 canonical invoice webhook event types. *)

  val withdrawal_webhook_event_types : string list
  (** The 6 canonical withdrawal webhook event types. *)

  val payment_channel_webhook_event_types : string list
  (** The 3 canonical payment channel deposit webhook event types. *)

  val webhook_event_types : string list
  (** All 18 canonical Paymos webhook event types. *)

  val terminal_webhook_event_types : string list
  (** The 9 terminal webhook event types (excludes advisory events such as
      [invoice.paid_late] and [withdrawal.completion_rewound]). *)

  val is_known_webhook_event_type : string -> bool
  (** [true] iff the event type is one of the 18 canonical webhook event types. *)

  val is_terminal_webhook_event_type : string -> bool
  (** [true] iff the event type denotes a terminal state transition. *)
end

(** {1 Pure OCaml FIPS 180-4 SHA-256 & Encodings} *)

module Sha256 : sig
  type ctx
  (** Incremental SHA-256 hashing context (domain-local, not shared globally). *)

  val init : unit -> ctx
  (** Create a fresh SHA-256 hashing context. *)

  val update : ctx -> string -> unit
  (** Feed all bytes of a string into the hashing context. *)

  val update_sub : ctx -> string -> off:int -> len:int -> unit
  (** Feed [len] bytes starting at offset [off] into the hashing context. *)

  val finalize : ctx -> string
  (** Finalize the hashing context, wipe temporary buffers, and return the
      raw 32-byte digest. *)

  val digest_bytes : string -> string
  (** Compute the raw 32-byte FIPS 180-4 SHA-256 digest of a message. *)

  val digest_hex : string -> string
  (** Compute the 64-character lowercase hexadecimal SHA-256 digest of a message. *)

  val to_hex : string -> string
  (** Encode arbitrary bytes as lowercase ASCII hexadecimal. *)

  val of_hex : string -> (string, string) result
  (** Decode even-length ASCII hexadecimal (upper or lower case) into raw bytes. *)

  val of_lower_hex : string -> (string, string) result
  (** Strictly decode even-length lowercase ASCII hexadecimal into raw bytes. *)

  val base64_encode : string -> string
  (** Encode arbitrary bytes using RFC 4648 standard Base64 with [=] padding. *)

  val base64_decode : string -> (string, string) result
  (** Strictly decode RFC 4648 standard Base64, rejecting non-canonical padding bits. *)
end

(** {1 Pure OCaml RFC 2104 HMAC-SHA256 & Constant-Time Equality} *)

module Hmac : sig
  val sha256_bytes : key:string -> message:string -> string
  (** Compute the raw 32-byte RFC 2104 HMAC-SHA256 MAC. *)

  val sha256_hex : key:string -> message:string -> string
  (** Compute the 64-character lowercase hex RFC 2104 HMAC-SHA256 MAC. *)

  val sha256_base64 : key:string -> message:string -> string
  (** Compute the 44-character RFC 4648 Base64 RFC 2104 HMAC-SHA256 MAC. *)

  val equal_constant_time : string -> string -> bool
  (** Branchless constant-time equality check over byte strings with zero
      early-exit branches. *)
end

(** {1 Depth-Bounded Pure OCaml RFC 8259 JSON Codec} *)

module Json : sig
  type t =
    | Null
    | Bool of bool
    | Int of int64
    | Float of float
    | String of string
    | Array of t list
    | Object of (string * t) list

  val default_max_depth : int
  (** Default maximum nesting depth ([64]). *)

  val default_max_bytes : int
  (** Default maximum payload size (4 MiB, [4_194_304]). *)

  val is_valid_utf8 : string -> bool
  (** Strict RFC 3629 UTF-8 validator (rejects overlong sequences, surrogates,
      and out-of-range code points). *)

  val parse :
    ?max_depth:int ->
    ?max_bytes:int ->
    ?reject_duplicate_keys:bool ->
    string ->
    (t, string) result
  (** Parse an RFC 8259 JSON payload with strict UTF-8 validation, UTF-16
      surrogate pair decoding, finite numbers, no trailing garbage, and
      configurable depth/size limits. *)

  val encode : t -> (string, string) result
  (** Serialize a JSON value to compact UTF-8 JSON, rejecting [NaN],
      [Infinity], invalid UTF-8 strings, and nesting deeper than {!default_max_depth}. *)

  val to_string : t -> string
  (** Serialize a JSON value or raise [Invalid_argument] on non-finite floats
      or invalid UTF-8. *)

  val member : string -> t -> t option
  (** Lookup a field in a JSON object (returns the last matching key if duplicated). *)

  val at_path : string list -> t -> t option
  (** Traverse a nested path of object keys. *)

  val as_string : t -> string option
  val as_bool : t -> bool option
  val as_int64 : t -> int64 option
  val as_int : t -> int option
  val as_float : t -> float option
  val as_list : t -> t list option
  val as_object : t -> (string * t) list option
  val equal : t -> t -> bool
end

(** {1 Canonical Merchant API v1 Request Signing} *)

module Signing : sig
  type signed_request = {
    authorization : string;
    timestamp : string;
    signature : string;
    canonical_string : string;
    body_hash : string;
    headers : (string * string) list;
  }

  val percent_encode_rfc3986 : string -> string
  (** RFC 3986 percent-encoding using uppercase hexadecimal digits. *)

  val encode_path_segment : string -> string
  (** Percent-encode a single URI path segment per RFC 3986. *)

  val percent_decode_strict_utf8 : string -> (string, string) result
  (** Strictly percent-decode a URI component into valid UTF-8, preserving ['+'] verbatim. *)

  val validate_request_path : string -> (string, string) result
  (** Validate an API request path against traversal segments, percent-encoded
      separators, whitespace, query/fragment injection, and control characters. *)

  val canonicalize_query : (string * string) list -> (string, string) result
  (** RFC 3986-encode, sort keys and repeated values, and prepend a leading ['?']
      when non-empty (returns [""] for an empty list). *)

  val canonicalize_raw_query : string -> (string, string) result
  (** Parse a raw query string (with or without leading ['?']) and re-canonicalize it. *)

  val body_hash : string -> string
  (** Lowercase hex SHA-256 of exact UTF-8 body bytes, or [""] (empty string)
      when the request has no body (never [sha256("")]). *)

  val build_canonical_string :
    timestamp:string ->
    meth:string ->
    path:string ->
    ?query:string ->
    ?body:string ->
    unit ->
    (string, string) result
  (** Build the canonical Paymos string to sign:
      [{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}]. *)

  val sign_request :
    api_key:string ->
    api_secret:string ->
    timestamp:string ->
    meth:string ->
    path:string ->
    ?query:string ->
    ?query_params:(string * string) list ->
    ?body:string ->
    ?user_agent:string ->
    unit ->
    (signed_request, string) result
  (** Sign a Merchant API v1 request, producing [Authorization: HMAC-SHA256 <key>:<b64>]
      and [X-Request-Timestamp: <unix_seconds>]. *)
end

(** {1 Fail-Closed Webhook Verification & Event Decoding} *)

module Webhook : sig
  val default_tolerance_seconds : int
  (** Default replay tolerance window in seconds ([300]). *)

  val max_signatures_per_header : int
  (** Maximum number of [v1=] signatures accepted in one header ([16]). *)

  type parsed_header = {
    timestamp : int64;
    signatures : string list;
  }

  type failure_reason =
    | Empty_secret
    | Invalid_tolerance
    | Invalid_clock
    | Missing_signature
    | Malformed_header
    | Timestamp_skew
    | Signature_mismatch
    | Invalid_payload

  type verification_result = {
    valid : bool;
    reason : failure_reason option;
    message : string;
    timestamp : int64 option;
    matched_index : int option;
    matched_secret_index : int option;
    signature_count : int;
    skew_seconds : int64 option;
  }

  type event = {
    event_id : string;
    event_type : string;
    version : int;
    occurred_at : int64;
    data : Json.t;
    raw_body : string;
  }

  type typed_event =
    | Invoice_event of event
    | Withdrawal_event of event
    | Payment_channel_deposit_event of event
    | Unknown_event of event

  val failure_reason_to_string : failure_reason -> string

  val extract_signature_header :
    (string * string) list -> (string, failure_reason) result
  (** Extract the single canonical [X-Webhook-Signature] header case-insensitively.
      Fails closed if missing, blank, or duplicated. Never accepts alias header names. *)

  val parse_signature_header : string -> (parsed_header, failure_reason) result
  (** Strictly parse [t={unix},v1={64-lower-hex}[,v1=...]]. Fails closed on
      duplicate [t=], malformed tokens, non-lowercase/non-64-char hex, or >16 signatures. *)

  val sign_payload :
    secret:string -> timestamp:int64 -> raw_body:string -> (string, string) result
  (** Compute the 64-char lowercase hex HMAC-SHA256 signature over [{t}.{raw_body}]. *)

  val build_signature_header :
    secret:string ->
    ?secondary_secret:string ->
    timestamp:int64 ->
    raw_body:string ->
    unit ->
    (string, string) result
  (** Build an [X-Webhook-Signature] header value (optionally with a second [v1=]
      for dual-secret rotation tests). *)

  val verify_detailed :
    ?tolerance_seconds:int ->
    ?now:int64 ->
    ?secondary_secret:string ->
    raw_body:string ->
    signature_header:string ->
    secret:string ->
    unit ->
    verification_result
  (** Fail-closed verification over exact raw body bytes with replay protection,
      optional secondary secret rotation, and branchless constant-time digest
      comparison across every [v1=] candidate. *)

  val verify :
    ?tolerance_seconds:int ->
    ?now:int64 ->
    ?secondary_secret:string ->
    raw_body:string ->
    signature_header:string ->
    secret:string ->
    unit ->
    bool
  (** Convenience boolean wrapper over {!verify_detailed}. *)

  val verify_and_parse :
    ?tolerance_seconds:int ->
    ?now:int64 ->
    ?secondary_secret:string ->
    raw_body:string ->
    signature_header:string ->
    secret:string ->
    unit ->
    (event, verification_result) result
  (** Verify [X-Webhook-Signature] over exact raw bytes first, then strictly
      parse the depth-bounded JSON webhook envelope. *)

  val classify_event : event -> typed_event
  (** Classify a decoded webhook event into invoice, withdrawal, payment channel
      deposit, or forward-compatible unknown event. *)

  val event_resource_id : event -> string option
  (** Extract the business resource ID ([inv_*], [wdr_*], or [pcd_*]) from [event.data]. *)

  val event_status : event -> string option
  (** Extract [data.status] from a decoded webhook event. *)

  val event_is_final : event -> bool option
  (** Extract [data.is_final] from a decoded webhook event. *)

  val event_is_test : event -> bool option
  (** Extract [data.is_test] from a decoded webhook event. *)
end

(** {1 Hosted Checkout URL Builder & Validator} *)

module Checkout : sig
  val validate_invoice_id : string -> (string, string) result
  (** Validate a Paymos invoice identifier for Hosted Checkout URL construction. *)

  val build_checkout_url : ?embed:bool -> string -> (string, string) result
  (** Build [https://checkout.paymos.io/invoice/{id}] (or with [?embed=true]
      when [~embed:true]). *)

  val validate_checkout_url : string -> (string, string) result
  (** Strictly validate a Paymos [payment_url] on [https://*.paymos.io],
      rejecting non-HTTPS schemes, userinfo, explicit ports, control characters,
      path traversal, fragments, non-Paymos hosts, and embedded secrets. *)
end

(** {1 RFC 9457 ProblemDetails & Secret Redaction} *)

module Problem : sig
  type field_error = {
    code : string option;
    field : string option;
    message : string option;
  }

  type error_kind =
    | Validation
    | Authentication
    | Permission
    | Not_found
    | Conflict
    | Gone
    | Rate_limit
    | Server
    | Unavailable
    | Unknown_status of int

  type t = {
    type_uri : string;
    title : string option;
    status : int;
    detail : string option;
    instance : string option;
    code : string option;
    field : string option;
    errors : field_error list;
    kind : error_kind;
  }

  val error_kind_of_status : int -> error_kind
  val error_kind_to_string : error_kind -> string

  val response_headers : unit -> (string * string) list
  (** Standard RFC 9457 security headers:
      [Content-Type: application/problem+json; charset=utf-8],
      [X-Content-Type-Options: nosniff], and [Cache-Control: no-store]. *)

  val redact_secrets : string -> string
  (** Linear-time redactor masking [sk_*], [whsec_*], [pk_*], [rk_*], [rs_*],
      [HMAC-SHA256] authorization values, and [v1=] webhook signatures. *)

  val parse : ?status:int -> string -> t
  (** Parse an RFC 9457 JSON error response (flat or multi-error) with safe
      secret redaction and non-throwing fallback. *)

  val make :
    ?title:string ->
    ?detail:string ->
    ?instance:string ->
    ?code:string ->
    ?field:string ->
    ?errors:field_error list ->
    status:int ->
    unit ->
    t
  (** Construct an RFC 9457 {!t} with canonical
      [https://paymos.io/docs/errors/codes#<code>] type URI when [code] is set. *)

  val to_json : t -> Json.t
  (** Serialize an RFC 9457 {!t} into {!Json.t}. *)
end

(** {1 Pluggable-Transport Merchant API v1 Client} *)

module Client : sig
  type key_kind =
    | Payment_live
    | Payment_sandbox
    | Payout_live
    | Payout_sandbox
    | Unknown_key

  val classify_api_key : string -> key_kind
  (** Classify an API key prefix into Payment Live/Sandbox or Payout Live/Sandbox. *)

  val normalize_base_url : string -> (string, string) result
  (** Validate and normalize an HTTPS public root origin against SSRF, IP literals,
      [localhost], internal suffixes, userinfo, and non-root paths. *)

  type request = {
    meth : string;
    url : string;
    headers : (string * string) list;
    body : string option;
    timeout_ms : int;
  }

  type response = {
    status : int;
    headers : (string * string) list;
    body : string;
  }

  type error =
    | Configuration_error of string
    | Validation_error of string
    | Transport_error of string
    | Redirect_rejected of { status : int; location : string option }
    | Response_too_large of { limit : int; actual : int }
    | Api_error of {
        status : int;
        problem : Problem.t;
        retry_after_seconds : int option;
        raw_body : string;
      }
    | Decode_error of string

  type transport = request -> (response, error) result
  (** Pluggable HTTP transport callback. Implementations MUST disable automatic
      HTTP redirects; any [3xx] response returned to the SDK is rejected with
      {!Redirect_rejected}. *)

  val error_to_string : error -> string
  (** Format an error safely with secrets redacted. *)

  type t
  (** Validated Paymos Merchant API v1 client. *)

  val create :
    ?base_url:string ->
    ?timeout_ms:int ->
    ?max_retries:int ->
    ?base_delay_ms:int ->
    ?max_response_bytes:int ->
    ?user_agent:string ->
    ?clock:(unit -> int64) ->
    ?sleep_ms:(int -> unit) ->
    api_key:string ->
    api_secret:string ->
    transport:transport ->
    unit ->
    (t, error) result
  (** Construct a validated Paymos client defaulting to [https://api.paymos.io]. *)

  val base_url : t -> string
  (** Return the validated normalized HTTPS base URL. *)

  val key_kind : t -> key_kind
  (** Return the classified key scope of the client's API key. *)

  val request_json :
    t ->
    meth:string ->
    path:string ->
    ?query:(string * string) list ->
    ?body:Json.t ->
    ?authenticated:bool ->
    unit ->
    (Json.t, error) result
  (** Execute a signed (or unauthenticated when [~authenticated:false]) JSON
      request with origin re-verification, redirect rejection, response size
      capping, and safe retries. *)

  type server_time = { server_time : int64 }

  type invoice_product = {
    title : string;
    description : string option;
    quantity : int;
    unit_amount : string;
  }

  type create_invoice_request = {
    project_id : string;
    amount : string;
    currency : string;
    external_order_id : string;
    network : string option;
    customer_fee_percent : int option;
    client_id : string option;
    products : invoice_product list option;
  }

  val make_create_invoice_request :
    ?network:string ->
    ?customer_fee_percent:int ->
    ?client_id:string ->
    ?products:invoice_product list ->
    project_id:string ->
    amount:string ->
    currency:string ->
    external_order_id:string ->
    unit ->
    create_invoice_request

  type invoice_order = {
    external_id : string option;
    amount : string;
    currency : string;
    products : invoice_product list;
  }

  type invoice_payment = {
    network : string option;
    currency : string option;
    address : string option;
    contract_address : string option;
    expected : string option;
    paid : string option;
    exchange_rate : string option;
    required_confirmations : int option;
  }

  type invoice = {
    invoice_id : string;
    project_id : string option;
    status : string;
    is_final : bool;
    is_test : bool;
    payment_url : string option;
    order : invoice_order option;
    payment : invoice_payment option;
    created_at : int64 option;
    updated_at : int64 option;
    raw : Json.t;
  }

  type invoice_list_params = {
    limit : int option;
    cursor : string option;
    external_order_id : string option;
    project_id : string option;
    created_from : int64 option;
    created_to : int64 option;
    statuses : string list;
  }

  val default_invoice_list_params : invoice_list_params

  type invoice_simulation_stage =
    | Paid
    | Overpaid
    | Underpay
    | Cancel
    | Paid_late

  type 'a cursor_page = {
    items : 'a list;
    next_cursor : string option;
    raw : Json.t;
  }

  val paginate :
    ?max_pages:int ->
    ?initial_cursor:string ->
    (string option -> ('a cursor_page, error) result) ->
    ('a list, error) result
  (** Traverse a cursor-paginated endpoint up to [max_pages] (default [100]),
      failing closed if the server repeats a cursor. *)

  type balance = {
    currency : string;
    available : string;
    on_hold : string option;
    raw : Json.t;
  }

  type create_withdrawal_request = {
    amount : string;
    currency : string;
    network : string;
    destination_address : string;
    external_order_id : string;
  }

  type withdrawal = {
    withdrawal_id : string;
    status : string;
    is_final : bool;
    is_test : bool;
    amount : string;
    fee : string option;
    currency : string;
    network : string;
    destination_address : string;
    external_order_id : string option;
    tx_hash : string option;
    explorer_url : string option;
    created_at : int64 option;
    completed_at : int64 option;
    raw : Json.t;
  }

  type withdrawal_list_params = {
    limit : int option;
    cursor : string option;
    external_order_id : string option;
    currency : string option;
    network : string option;
    statuses : string list;
  }

  val default_withdrawal_list_params : withdrawal_list_params

  type withdrawal_simulation_status =
    | Withdrawal_completed
    | Withdrawal_failed
    | Withdrawal_cancelled

  type refund_mode = Full | Overpayment

  type create_refund_request = {
    invoice_id : string;
    mode : refund_mode;
    external_order_id : string;
  }

  type refund = {
    withdrawal_id : string;
    invoice_id : string;
    mode : string;
    external_order_id : string option;
    status : string;
    is_final : bool;
    is_test : bool;
    amount : string;
    fee : string option;
    currency : string;
    network : string;
    destination_address : string option;
    first_sender : string;
    tx_hash : string option;
    explorer_url : string option;
    created_at : int64;
    completed_at : int64 option;
    refund_type : string option;
    project_id : string option;
    raw : Json.t;
  }

  type refund_list_params = {
    limit : int option;
    cursor : string option;
    invoice_id : string option;
    created_from : string option;
    created_to : string option;
    statuses : string list;
  }

  val default_refund_list_params : refund_list_params

  type refund_simulation_status =
    | Refund_completed
    | Refund_failed
    | Refund_cancelled

  type channel_token = {
    symbol : string;
    minimum_deposit : string option;
  }

  type channel_network = {
    network : string;
    status : string;
    address : string option;
    tokens : channel_token list;
  }

  type payment_channel = {
    id : string;
    project_id : string option;
    external_id : string;
    status : string;
    is_fully_provisioned : bool;
    is_test : bool;
    networks : channel_network list;
    created_at : int64 option;
    raw : Json.t;
  }

  type payment_channel_list_params = {
    limit : int option;
    cursor : string option;
    project_id : string option;
    external_id : string option;
    status : string option;
  }

  val default_payment_channel_list_params : payment_channel_list_params

  type payment_channel_deposit = {
    id : string;
    payment_channel_id : string option;
    status : string;
    is_final : bool;
    is_test : bool;
    network : string;
    currency : string;
    gross : string;
    fee : string option;
    net : string option;
    source_address : string option;
    destination_address : string option;
    contract_address : string option;
    tx_hash : string option;
    raw : Json.t;
  }

  type deposit_list_params = {
    limit : int option;
    cursor : string option;
    payment_channel_id : string option;
    status : string option;
  }

  val default_deposit_list_params : deposit_list_params

  (** {2 System} *)

  val get_time : t -> (server_time, error) result
  (** Fetch unauthenticated Paymos server Unix time via [GET /v1/time]. *)

  (** {2 Invoices (Payment key [pk_*])} *)

  val create_invoice : t -> create_invoice_request -> (invoice, error) result
  (** Create an invoice via [POST /v1/invoices]. *)

  val get_invoice : t -> string -> (invoice, error) result
  (** Retrieve an invoice via [GET /v1/invoices/{id}]. *)

  val list_invoices :
    t ->
    ?params:invoice_list_params ->
    unit ->
    (invoice cursor_page, error) result
  (** List a cursor-paginated page of invoices via [GET /v1/invoices]. *)

  val cancel_invoice :
    t -> invoice_id:string -> reason:string -> (invoice, error) result
  (** Cancel an invoice via [POST /v1/invoices/{id}/cancel]. *)

  val confirm_invoice_payment :
    t ->
    invoice_id:string ->
    currency:string ->
    network:string ->
    (invoice, error) result
  (** Confirm the customer's asset/network selection via
      [POST /v1/invoices/{id}/confirm-payment]. *)

  val simulate_sandbox_payment :
    t ->
    invoice_id:string ->
    stage:invoice_simulation_stage ->
    (invoice, error) result
  (** Simulate a Sandbox invoice lifecycle transition via
      [POST /v1/sandbox/invoices/{id}/simulate-payment]. Blocked locally for
      Live keys ([pk_live_*], [rk_live_*]) and Payout keys ([rk_test_*]). *)

  (** {2 Balances & Withdrawals (Payout key [rk_*])} *)

  val get_balances : t -> (balance list, error) result
  (** Retrieve unified double-entry merchant balances per asset via
      [GET /v1/balances]. Enforces a Payout key ([rk_*]) locally. *)

  val create_withdrawal :
    t -> create_withdrawal_request -> (withdrawal, error) result
  (** Create a withdrawal via [POST /v1/withdrawals]. Enforces a Payout key
      ([rk_*]) and rejects deposit-only networks ([NEAR], [SUI]) locally. *)

  val get_withdrawal : t -> string -> (withdrawal, error) result
  (** Retrieve a withdrawal via [GET /v1/withdrawals/{id}]. *)

  val list_withdrawals :
    t ->
    ?params:withdrawal_list_params ->
    unit ->
    (withdrawal cursor_page, error) result
  (** List withdrawals via [GET /v1/withdrawals]. *)

  val cancel_withdrawal : t -> string -> (withdrawal, error) result
  (** Cancel a pending withdrawal via [POST /v1/withdrawals/{id}/cancel]. *)

  val simulate_sandbox_withdrawal_completion :
    t ->
    withdrawal_id:string ->
    status:withdrawal_simulation_status ->
    (withdrawal, error) result
  (** Simulate a Sandbox withdrawal outcome via
      [POST /v1/sandbox/withdrawals/{id}/simulate-completion]. Enforces [rk_test_*] locally. *)

  (** {2 Refunds (Payment key [pk_*])} *)

  val create_refund : t -> create_refund_request -> (refund, error) result
  (** Create a server-calculated invoice refund via [POST /v1/refunds]. *)

  val get_refund : t -> string -> (refund, error) result
  (** Retrieve a refund via [GET /v1/refunds/{id}]. *)

  val list_refunds :
    t ->
    ?params:refund_list_params ->
    unit ->
    (refund cursor_page, error) result
  (** List refunds via [GET /v1/refunds]. *)

  val simulate_sandbox_refund :
    t ->
    refund_id:string ->
    status:refund_simulation_status ->
    (refund, error) result
  (** Simulate a Sandbox refund outcome via
      [POST /v1/sandbox/refunds/{id}/simulate]. Enforces [pk_test_*] locally. *)

  (** {2 Payment Channels & Deposits (Payment key [pk_*])} *)

  val create_payment_channel :
    t -> project_id:string -> external_id:string -> (payment_channel, error) result
  (** Create or replay an idempotent Payment Channel via [POST /v1/payment-channels]. *)

  val get_payment_channel : t -> string -> (payment_channel, error) result
  (** Retrieve a Payment Channel via [GET /v1/payment-channels/{id}]. *)

  val list_payment_channels :
    t ->
    ?params:payment_channel_list_params ->
    unit ->
    (payment_channel cursor_page, error) result
  (** List Payment Channels via [GET /v1/payment-channels]. *)

  val block_payment_channel : t -> string -> (payment_channel, error) result
  (** Retire/block a Payment Channel via [POST /v1/payment-channels/{id}/block]. *)

  val unblock_payment_channel : t -> string -> (payment_channel, error) result
  (** Unblock a Payment Channel via [POST /v1/payment-channels/{id}/unblock]. *)

  val get_payment_channel_deposit :
    t -> string -> (payment_channel_deposit, error) result
  (** Retrieve a Payment Channel deposit via [GET /v1/payment-channel-deposits/{id}]. *)

  val list_payment_channel_deposits :
    t ->
    ?params:deposit_list_params ->
    unit ->
    (payment_channel_deposit cursor_page, error) result
  (** List Payment Channel deposits via [GET /v1/payment-channel-deposits]. *)
end
