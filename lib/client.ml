(* Pluggable-transport Merchant API v1 client with anti-SSRF origin guard,
   redirect rejection, local key-scope guards, safe retries, and cursor pagination. *)

type key_kind =
  | Payment_live
  | Payment_sandbox
  | Payout_live
  | Payout_sandbox
  | Unknown_key

let has_prefix ~prefix s =
  let plen = String.length prefix in
  String.length s >= plen && String.sub s 0 plen = prefix

let has_suffix ~suffix s =
  let slen = String.length suffix in
  let len = String.length s in
  len >= slen && String.sub s (len - slen) slen = suffix

let classify_api_key key =
  if has_prefix ~prefix:"pk_live_" key then Payment_live
  else if has_prefix ~prefix:"pk_test_" key then Payment_sandbox
  else if has_prefix ~prefix:"rk_live_" key then Payout_live
  else if has_prefix ~prefix:"rk_test_" key then Payout_sandbox
  else Unknown_key

(* Anti-SSRF HTTPS public root origin validation. *)

let blocked_hostnames =
  [
    "localhost";
    "ip6-localhost";
    "ip6-loopback";
    "localhost.localdomain";
    "metadata";
    "metadata.google.internal";
  ]

let blocked_hostname_suffixes =
  [
    ".localhost";
    ".local";
    ".internal";
    ".home.arpa";
    ".localdomain";
    ".lan";
    ".arpa";
    ".corp";
    ".intranet";
    ".private";
    ".localnet";
  ]

let is_lower_alpha c = c >= 'a' && c <= 'z'
let is_digit c = c >= '0' && c <= '9'

let is_valid_dns_label lbl =
  let len = String.length lbl in
  if len = 0 || len > 63 then false
  else
    let is_alnum c = is_lower_alpha c || is_digit c in
    if not (is_alnum lbl.[0] && is_alnum lbl.[len - 1]) then false
    else
      let rec loop i =
        if i >= len then true
        else
          let c = lbl.[i] in
          if is_alnum c || c = '-' then loop (i + 1) else false
      in
      loop 0

let is_all_lower_alpha s =
  let len = String.length s in
  let rec loop i =
    if i >= len then true
    else if is_lower_alpha s.[i] then loop (i + 1)
    else false
  in
  len > 0 && loop 0

let is_valid_icann_tld tld =
  let len = String.length tld in
  if len >= 2 && len <= 63 && is_all_lower_alpha tld then true
  else if has_prefix ~prefix:"xn--" tld && len > 4 && len <= 63 then
    is_valid_dns_label tld
  else false

let is_valid_public_dns_host host =
  let len = String.length host in
  if len = 0 || len > 253 then false
  else if host.[0] = '.' || host.[len - 1] = '.' then false
  else if List.mem host blocked_hostnames then false
  else if
    List.exists (fun suffix -> has_suffix ~suffix host) blocked_hostname_suffixes
  then false
  else
    let labels = String.split_on_char '.' host in
    match List.rev labels with
    | tld :: _ :: _ ->
        List.for_all is_valid_dns_label labels && is_valid_icann_tld tld
    | _ -> false

let parse_canonical_port raw_port =
  let len = String.length raw_port in
  if len = 0 || len > 5 || raw_port.[0] < '1' || raw_port.[0] > '9' then None
  else
    let rec loop i acc =
      if i >= len then if acc >= 1 && acc <= 65535 then Some acc else None
      else if is_digit raw_port.[i] then
        loop (i + 1) ((acc * 10) + (Char.code raw_port.[i] - Char.code '0'))
      else None
    in
    loop 0 0

let normalize_base_url raw =
  let len = String.length raw in
  if
    len = 0
    || (not (Signing.is_ascii raw))
    || String.trim raw <> raw
    || Signing.has_control_or_c1 raw
    || Signing.has_whitespace raw
    || String.contains raw '\\'
    || String.contains raw '?'
    || String.contains raw '#'
  then
    Error
      "Invalid base_url: must be a public root https:// DNS URL without userinfo, query, fragment, IP literal, or non-root path."
  else if len <= 8 || String.lowercase_ascii (String.sub raw 0 8) <> "https://"
  then
    Error
      "Invalid base_url: must use https:// scheme."
  else
    let after = String.sub raw 8 (len - 8) in
    let raw_auth, raw_path =
      match String.index_opt after '/' with
      | None -> (after, "")
      | Some idx ->
          ( String.sub after 0 idx,
            String.sub after idx (String.length after - idx) )
    in
    if
      (raw_path <> "" && raw_path <> "/")
      || raw_auth = ""
      || String.contains raw_auth '@'
      || String.contains raw_auth '['
      || String.contains raw_auth ']'
      || String.contains raw_auth '%'
    then
      Error
        "Invalid base_url: must be a root https:// origin without credentials, IPv6 brackets, or non-root path."
    else
      let host_port =
        match String.split_on_char ':' raw_auth with
        | [ h ] when h <> "" -> Ok (String.lowercase_ascii h, None)
        | [ h; p ] when h <> "" -> (
            match parse_canonical_port p with
            | Some port -> Ok (String.lowercase_ascii h, Some port)
            | None -> Error "Invalid base_url: port must be between 1 and 65535.")
        | _ -> Error "Invalid base_url: malformed host or port."
      in
      match host_port with
      | Error _ as err -> err
      | Ok (host, port_opt) ->
          if not (is_valid_public_dns_host host) then
            Error
              "Invalid base_url: host must be a public multi-label DNS name (not localhost, internal domain, or IP literal)."
          else
            match port_opt with
            | Some p when p <> 443 ->
                Ok (Printf.sprintf "https://%s:%d" host p)
            | _ -> Ok ("https://" ^ host)

let verify_target_origin ~base_url ~full_url =
  let prefix = base_url ^ "/" in
  if
    has_prefix ~prefix full_url
    && Signing.is_ascii full_url
    && (not (Signing.has_control_or_c1 full_url))
    && (not (Signing.has_whitespace full_url))
    && (not (String.contains full_url '\\'))
    && not (String.contains full_url '#')
  then
    let blen = String.length base_url in
    let after = String.sub full_url blen (String.length full_url - blen) in
    if String.length after >= 2 && after.[0] = '/' && after.[1] = '/' then
      Error "Constructed request URL has a double leading slash."
    else Ok ()
  else
    Error "Constructed request URL does not match configured HTTPS base_url origin."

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

let error_to_string = function
  | Configuration_error msg ->
      "Paymos configuration error: " ^ Problem.redact_secrets msg
  | Validation_error msg ->
      "Paymos validation error: " ^ Problem.redact_secrets msg
  | Transport_error msg ->
      "Paymos transport error: " ^ Problem.redact_secrets msg
  | Redirect_rejected { status; location } -> (
      match location with
      | Some loc ->
          Printf.sprintf
            "Paymos security error: HTTP %d redirect to %s rejected (redirects disabled)"
            status (Problem.redact_secrets loc)
      | None ->
          Printf.sprintf
            "Paymos security error: HTTP %d redirect rejected (redirects disabled)"
            status)
  | Response_too_large { limit; actual } ->
      Printf.sprintf
        "Paymos response size limit exceeded: received %d bytes (limit %d)"
        actual limit
  | Api_error { status; problem; _ } -> (
      let code_s = Option.value problem.code ~default:(Problem.error_kind_to_string problem.kind) in
      match problem.detail with
      | Some d -> Printf.sprintf "Paymos API error (HTTP %d, %s): %s" status code_s d
      | None -> Printf.sprintf "Paymos API error (HTTP %d, %s)" status code_s)
  | Decode_error msg ->
      "Paymos decode error: " ^ Problem.redact_secrets msg

type t = {
  api_key : string;
  api_secret : string;
  key_kind : key_kind;
  base_url : string;
  timeout_ms : int;
  max_retries : int;
  base_delay_ms : int;
  max_response_bytes : int;
  user_agent : string;
  transport : transport;
  clock : unit -> int64;
  sleep_ms : int -> unit;
}

let default_clock () = Int64.of_float (Unix.time ())

let default_sleep_ms ms =
  if ms > 0 then
    ignore (Unix.select [] [] [] (float_of_int ms /. 1000.0))

let create
    ?(base_url = Constants.api_base_url)
    ?(timeout_ms = Constants.default_timeout_ms)
    ?(max_retries = Constants.default_max_retries)
    ?(base_delay_ms = Constants.default_base_delay_ms)
    ?(max_response_bytes = Constants.default_max_response_bytes)
    ?(user_agent = Constants.default_user_agent)
    ?(clock = default_clock)
    ?(sleep_ms = default_sleep_ms)
    ~api_key
    ~api_secret
    ~transport
    () =
  match
    ( Signing.validate_api_key api_key,
      Signing.validate_api_secret api_secret,
      normalize_base_url base_url )
  with
  | Error msg, _, _ | _, Error msg, _ | _, _, Error msg ->
      Error (Configuration_error msg)
  | Ok clean_key, Ok clean_secret, Ok norm_base ->
      if timeout_ms <= 0 || timeout_ms > Constants.max_timeout_ms then
        Error
          (Configuration_error
             "timeout_ms must be between 1 and 2147000 milliseconds.")
      else if max_retries < 0 || max_retries > 10 then
        Error (Configuration_error "max_retries must be between 0 and 10.")
      else if base_delay_ms < 0 || base_delay_ms > Constants.max_retry_delay_ms
      then
        Error
          (Configuration_error "base_delay_ms must be between 0 and 30000.")
      else if max_response_bytes <= 0 || max_response_bytes > 16 * 1024 * 1024
      then
        Error
          (Configuration_error
             "max_response_bytes must be between 1 and 16777216 bytes.")
      else if
        String.trim user_agent = "" || Signing.has_control_or_c1 user_agent
      then
        Error
          (Configuration_error
             "user_agent must be non-empty and contain no control characters.")
      else
        Ok
          {
            api_key = clean_key;
            api_secret = clean_secret;
            key_kind = classify_api_key clean_key;
            base_url = norm_base;
            timeout_ms;
            max_retries;
            base_delay_ms;
            max_response_bytes;
            user_agent = String.trim user_agent;
            transport;
            clock;
            sleep_ms;
          }

let base_url client = client.base_url
let key_kind client = client.key_kind

(* Header lookup & Retry-After parsing *)

let find_header_ci name headers =
  let target = String.lowercase_ascii name in
  let rec loop = function
    | [] -> None
    | (k, v) :: rest ->
        if String.lowercase_ascii (String.trim k) = target then Some v
        else loop rest
  in
  loop headers

let parse_retry_after_seconds headers =
  match find_header_ci "Retry-After" headers with
  | None -> None
  | Some raw ->
      let s = String.trim raw in
      let len = String.length s in
      if len = 0 then None
      else
        let rec all_digits i =
          if i >= len then true
          else if is_digit s.[i] then all_digits (i + 1)
          else false
        in
        if not (all_digits 0) then None
        else
          let rec strip_zeros i =
            if i < len && s.[i] = '0' then strip_zeros (i + 1) else i
          in
          let start = strip_zeros 0 in
          if start = len then Some 0
          else if len - start > 6 then Some 86400
          else
            let v = int_of_string (String.sub s start (len - start)) in
            Some (min 86400 v)

let is_idempotent_method = function
  | "GET" | "HEAD" | "OPTIONS" -> true
  | _ -> false

let is_retryable_429_method = function
  | "POST" -> true
  | m -> is_idempotent_method m

let compute_backoff_ms ~base_delay_ms ~attempt =
  let capped = min (max 0 attempt) 10 in
  let factor = 1 lsl capped in
  min Constants.max_retry_delay_ms (max 0 base_delay_ms * factor)

let request_json
    client
    ~meth
    ~path
    ?(query = [])
    ?body
    ?(authenticated = true)
    () =
  let prepared =
    match
      ( Signing.validate_http_method meth,
        Signing.validate_request_path path,
        Signing.canonicalize_query query )
    with
    | Error msg, _, _ | _, Error msg, _ | _, _, Error msg ->
        Error (Validation_error msg)
    | Ok upper_meth, Ok clean_path, Ok query_str -> (
        let full_url = client.base_url ^ clean_path ^ query_str in
        match verify_target_origin ~base_url:client.base_url ~full_url with
        | Error msg -> Error (Configuration_error msg)
        | Ok () -> (
            match body with
            | None -> Ok (upper_meth, clean_path, query_str, full_url, None)
            | Some j -> (
                match Json.encode j with
                | Error msg -> Error (Validation_error msg)
                | Ok raw_json ->
                    Ok (upper_meth, clean_path, query_str, full_url, Some raw_json))))
  in
  match prepared with
  | Error _ as err -> err
  | Ok (upper_meth, clean_path, query_str, full_url, body_opt) ->
      let body_str = Option.value body_opt ~default:"" in
      let rec attempt_loop attempt =
        let headers_res =
          if authenticated then
            match Signing.validate_timestamp_int64 (client.clock ()) with
            | Error msg -> Error (Validation_error msg)
            | Ok ts_str -> (
                match
                  Signing.sign_request ~api_key:client.api_key
                    ~api_secret:client.api_secret ~timestamp:ts_str
                    ~meth:upper_meth ~path:clean_path ~query:query_str
                    ~body:body_str ~user_agent:client.user_agent ()
                with
                | Error msg -> Error (Validation_error msg)
                | Ok signed -> Ok signed.headers)
          else
            let base =
              [
                ("Accept", "application/json");
                ("User-Agent", client.user_agent);
              ]
            in
            Ok
              (if body_str <> "" then
                 base @ [ ("Content-Type", "application/json") ]
               else base)
        in
        match headers_res with
        | Error _ as err -> err
        | Ok headers -> (
            let req =
              {
                meth = upper_meth;
                url = full_url;
                headers;
                body = body_opt;
                timeout_ms = client.timeout_ms;
              }
            in
            match client.transport req with
            | Error (Transport_error _ as err) ->
                if attempt < client.max_retries && is_idempotent_method upper_meth
                then (
                  let delay =
                    compute_backoff_ms ~base_delay_ms:client.base_delay_ms
                      ~attempt
                  in
                  if delay > 0 then client.sleep_ms delay;
                  attempt_loop (attempt + 1))
                else Error err
            | Error _ as err -> err
            | Ok resp ->
                if resp.status >= 300 && resp.status <= 399 then
                  let location =
                    Option.map Problem.redact_secrets
                      (find_header_ci "Location" resp.headers)
                  in
                  Error (Redirect_rejected { status = resp.status; location })
                else
                  let actual_len = String.length resp.body in
                  if actual_len > client.max_response_bytes then
                    Error
                      (Response_too_large
                         { limit = client.max_response_bytes; actual = actual_len })
                  else
                    let st = resp.status in
                    let should_retry =
                      (st = 429 && is_retryable_429_method upper_meth)
                      || (st >= 500 && st <= 599 && is_idempotent_method upper_meth)
                    in
                    if attempt < client.max_retries && should_retry then (
                      let retry_after_ms =
                        match parse_retry_after_seconds resp.headers with
                        | None -> 0
                        | Some s -> min Constants.max_retry_delay_ms (s * 1000)
                      in
                      let backoff =
                        compute_backoff_ms ~base_delay_ms:client.base_delay_ms
                          ~attempt
                      in
                      let delay =
                        min Constants.max_retry_delay_ms
                          (max backoff retry_after_ms)
                      in
                      if delay > 0 then client.sleep_ms delay;
                      attempt_loop (attempt + 1))
                    else if st < 200 || st >= 300 then
                      let problem = Problem.parse ~status:st resp.body in
                      let retry_after_seconds =
                        parse_retry_after_seconds resp.headers
                      in
                      Error
                        (Api_error
                           {
                             status = st;
                             problem;
                             retry_after_seconds;
                             raw_body = Problem.redact_secrets resp.body;
                           })
                    else
                      match
                        Json.parse ~max_depth:Constants.max_json_depth
                          ~max_bytes:
                            (min Constants.max_json_bytes
                               client.max_response_bytes)
                          resp.body
                      with
                      | Ok j -> Ok j
                      | Error msg -> Error (Decode_error msg))
      in
      attempt_loop 0

(* Local key-scope guards *)

let require_payment_key client =
  match client.key_kind with
  | Payment_live | Payment_sandbox -> Ok ()
  | Payout_live | Payout_sandbox ->
      Error
        (Configuration_error
           "This endpoint requires a Payment key (pk_live_* or pk_test_*); Payout keys (rk_*) are not permitted.")
  | Unknown_key ->
      Error
        (Configuration_error
           "This endpoint requires a Payment key prefixed with pk_live_ or pk_test_.")

let require_payment_sandbox_key client =
  match client.key_kind with
  | Payment_sandbox -> Ok ()
  | Payment_live ->
      Error
        (Configuration_error
           "Sandbox simulation is blocked locally for Production Live keys (pk_live_*); use a Sandbox Payment key (pk_test_*).")
  | Payout_live | Payout_sandbox ->
      Error
        (Configuration_error
           "Invoice sandbox simulation is blocked locally for Payout keys (rk_*); use a Sandbox Payment key (pk_test_*).")
  | Unknown_key ->
      Error
        (Configuration_error
           "Sandbox simulation requires a Sandbox Payment key (pk_test_*).")

let require_payout_key client =
  match client.key_kind with
  | Payout_live | Payout_sandbox -> Ok ()
  | Payment_live | Payment_sandbox ->
      Error
        (Configuration_error
           "This endpoint requires a Payout key (rk_live_* or rk_test_*); Payment keys (pk_*) are not permitted.")
  | Unknown_key ->
      Error
        (Configuration_error
           "This endpoint requires a Payout key prefixed with rk_live_ or rk_test_.")

let require_payout_sandbox_key client =
  match client.key_kind with
  | Payout_sandbox -> Ok ()
  | Payout_live ->
      Error
        (Configuration_error
           "Withdrawal sandbox simulation is blocked locally for Production Live keys (rk_live_*); use a Sandbox Payout key (rk_test_*).")
  | Payment_live | Payment_sandbox ->
      Error
        (Configuration_error
           "Withdrawal sandbox simulation requires a Sandbox Payout key (rk_test_*).")
  | Unknown_key ->
      Error
        (Configuration_error
           "Withdrawal sandbox simulation requires a Sandbox Payout key (rk_test_*).")

(* Input validation helpers *)

let require_path_id field_name raw =
  if Signing.has_nul raw || Signing.has_control_or_c1 raw then
    Error
      (Validation_error
         (Printf.sprintf "Parameter '%s' must not contain control characters."
            field_name))
  else
    let clean = String.trim raw in
    if
      clean = ""
      || clean = "."
      || clean = ".."
      || String.contains clean '/'
      || String.contains clean '\\'
    then
      Error
        (Validation_error
           (Printf.sprintf "Parameter '%s' is invalid." field_name))
    else Ok clean

let require_non_empty field_name raw =
  if Signing.has_nul raw || Signing.has_control_or_c1 raw then
    Error
      (Validation_error
         (Printf.sprintf "Parameter '%s' must not contain control characters."
            field_name))
  else
    let clean = String.trim raw in
    if clean = "" then
      Error
        (Validation_error
           (Printf.sprintf "Parameter '%s' must be non-empty." field_name))
    else Ok clean

let optional_non_empty field_name = function
  | None -> Ok None
  | Some v -> Result.map Option.some (require_non_empty field_name v)

let validate_limit = function
  | None -> Ok None
  | Some l when l >= 1 && l <= 100 -> Ok (Some ("limit", string_of_int l))
  | Some _ -> Error (Validation_error "Parameter 'limit' must be between 1 and 100.")

(* JSON decoding helpers *)

let req_string obj key =
  match Option.bind (Json.member key obj) Json.as_string with
  | Some s -> Ok s
  | None -> Error (Decode_error (Printf.sprintf "Missing or invalid string field '%s'" key))

let opt_string obj key =
  match Json.member key obj with
  | None | Some Json.Null -> Ok None
  | Some (Json.String s) -> Ok (Some s)
  | Some _ -> Error (Decode_error (Printf.sprintf "Invalid string field '%s'" key))

let req_int64 obj key =
  match Option.bind (Json.member key obj) Json.as_int64 with
  | Some n -> Ok n
  | None -> Error (Decode_error (Printf.sprintf "Missing or invalid integer field '%s'" key))

let opt_int64 obj key =
  match Json.member key obj with
  | None | Some Json.Null -> Ok None
  | Some (Json.Int n) -> Ok (Some n)
  | Some _ -> Error (Decode_error (Printf.sprintf "Invalid integer field '%s'" key))

let opt_int obj key =
  match Json.member key obj with
  | None | Some Json.Null -> Ok None
  | Some j -> (
      match Json.as_int j with
      | Some n -> Ok (Some n)
      | None -> Error (Decode_error (Printf.sprintf "Invalid int field '%s'" key)))

let opt_bool ~default obj key =
  match Json.member key obj with
  | None | Some Json.Null -> Ok default
  | Some (Json.Bool b) -> Ok b
  | Some _ -> Error (Decode_error (Printf.sprintf "Invalid boolean field '%s'" key))

let decode_list decoder xs =
  let rec loop acc = function
    | [] -> Ok (List.rev acc)
    | x :: rest -> (
        match decoder x with
        | Ok v -> loop (v :: acc) rest
        | Error _ as err -> err)
  in
  loop [] xs

let ( let* ) = Result.bind

(* Domain types & codecs *)

type server_time = { server_time : int64 }

let decode_server_time json =
  let* server_time = req_int64 json "server_time" in
  Ok { server_time }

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

let make_create_invoice_request
    ?network
    ?customer_fee_percent
    ?client_id
    ?products
    ~project_id
    ~amount
    ~currency
    ~external_order_id
    () =
  {
    project_id;
    amount;
    currency;
    external_order_id;
    network;
    customer_fee_percent;
    client_id;
    products;
  }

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

let default_invoice_list_params =
  {
    limit = None;
    cursor = None;
    external_order_id = None;
    project_id = None;
    created_from = None;
    created_to = None;
    statuses = [];
  }

type invoice_simulation_stage =
  | Paid
  | Overpaid
  | Underpay
  | Cancel
  | Paid_late

let simulation_stage_to_string = function
  | Paid -> "paid"
  | Overpaid -> "overpaid"
  | Underpay -> "underpay"
  | Cancel -> "cancel"
  | Paid_late -> "paid_late"

let decode_invoice_product json =
  let* title = req_string json "title" in
  let* description = opt_string json "description" in
  let* quantity =
    match Option.bind (Json.member "quantity" json) Json.as_int with
    | Some q -> Ok q
    | None -> Error (Decode_error "Missing or invalid products[].quantity")
  in
  let* unit_amount = req_string json "unit_amount" in
  Ok { title; description; quantity; unit_amount }

let decode_invoice_order json =
  let* external_id = opt_string json "external_id" in
  let* amount = req_string json "amount" in
  let* currency = req_string json "currency" in
  let* products =
    match Json.member "products" json with
    | None | Some Json.Null -> Ok []
    | Some (Json.Array items) -> decode_list decode_invoice_product items
    | Some _ -> Error (Decode_error "Invalid order.products field")
  in
  Ok { external_id; amount; currency; products }

let decode_invoice_payment json =
  let* network = opt_string json "network" in
  let* currency = opt_string json "currency" in
  let* address = opt_string json "address" in
  let* contract_address = opt_string json "contract_address" in
  let* expected = opt_string json "expected" in
  let* paid = opt_string json "paid" in
  let* exchange_rate = opt_string json "exchange_rate" in
  let* required_confirmations = opt_int json "required_confirmations" in
  Ok
    {
      network;
      currency;
      address;
      contract_address;
      expected;
      paid;
      exchange_rate;
      required_confirmations;
    }

let decode_invoice json =
  let* invoice_id = req_string json "invoice_id" in
  let* project_id = opt_string json "project_id" in
  let* status = req_string json "status" in
  let* is_final = opt_bool ~default:false json "is_final" in
  let* is_test = opt_bool ~default:false json "is_test" in
  let* payment_url =
    match opt_string json "payment_url" with
    | Error _ as err -> err
    | Ok None -> Ok None
    | Ok (Some url) -> (
        match Checkout.validate_checkout_url url with
        | Ok safe -> Ok (Some safe)
        | Error msg -> Error (Decode_error ("Invalid invoice.payment_url: " ^ msg)))
  in
  let* order =
    match Json.member "order" json with
    | None | Some Json.Null -> Ok None
    | Some (Json.Object _ as o) -> Result.map Option.some (decode_invoice_order o)
    | Some _ -> Error (Decode_error "Invalid invoice.order field")
  in
  let* payment =
    match Json.member "payment" json with
    | None | Some Json.Null -> Ok None
    | Some (Json.Object _ as p) ->
        Result.map Option.some (decode_invoice_payment p)
    | Some _ -> Error (Decode_error "Invalid invoice.payment field")
  in
  let* created_at = opt_int64 json "created_at" in
  let* updated_at = opt_int64 json "updated_at" in
  Ok
    {
      invoice_id;
      project_id;
      status;
      is_final;
      is_test;
      payment_url;
      order;
      payment;
      created_at;
      updated_at;
      raw = json;
    }

type 'a cursor_page = {
  items : 'a list;
  next_cursor : string option;
  raw : Json.t;
}

let decode_cursor_page decode_item json =
  let* items_json =
    match Json.member "items" json with
    | Some (Json.Array xs) -> Ok xs
    | _ -> Error (Decode_error "Cursor page response is missing 'items' array")
  in
  let* items = decode_list decode_item items_json in
  let* next_cursor = opt_string json "next_cursor" in
  Ok { items; next_cursor; raw = json }

let paginate ?(max_pages = Constants.default_max_pages) ?initial_cursor fetch_page =
  if max_pages <= 0 then
    Error (Validation_error "Pagination max_pages must be positive.")
  else
    let seen = Hashtbl.create 16 in
    (match initial_cursor with
    | Some c when c <> "" -> Hashtbl.add seen c ()
    | _ -> ());
    let rec loop pages_fetched cursor acc =
      match fetch_page cursor with
      | Error _ as err -> err
      | Ok page -> (
          let next_pages = pages_fetched + 1 in
          let next_acc = List.rev_append page.items acc in
          match page.next_cursor with
          | None | Some "" -> Ok (List.rev next_acc)
          | Some next_c ->
              if Hashtbl.mem seen next_c then
                Error
                  (Validation_error "API returned a repeated pagination cursor.")
              else if next_pages >= max_pages then Ok (List.rev next_acc)
              else (
                Hashtbl.add seen next_c ();
                loop next_pages (Some next_c) next_acc))
    in
    loop 0 initial_cursor []

(* Balances & Withdrawals *)

type balance = {
  currency : string;
  available : string;
  on_hold : string option;
  raw : Json.t;
}

let decode_balance json =
  let* currency = req_string json "currency" in
  let* available = req_string json "available" in
  let* on_hold = opt_string json "on_hold" in
  Ok { currency; available; on_hold; raw = json }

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

let default_withdrawal_list_params =
  {
    limit = None;
    cursor = None;
    external_order_id = None;
    currency = None;
    network = None;
    statuses = [];
  }

type withdrawal_simulation_status =
  | Withdrawal_completed
  | Withdrawal_failed
  | Withdrawal_cancelled

let withdrawal_sim_to_string = function
  | Withdrawal_completed -> "completed"
  | Withdrawal_failed -> "failed"
  | Withdrawal_cancelled -> "cancelled"

let decode_withdrawal json =
  let* withdrawal_id = req_string json "withdrawal_id" in
  let* status = req_string json "status" in
  let* is_final = opt_bool ~default:false json "is_final" in
  let* is_test = opt_bool ~default:false json "is_test" in
  let* amount = req_string json "amount" in
  let* fee = opt_string json "fee" in
  let* currency = req_string json "currency" in
  let* network = req_string json "network" in
  let* destination_address = req_string json "destination_address" in
  let* external_order_id = opt_string json "external_order_id" in
  let* tx_hash = opt_string json "tx_hash" in
  let* explorer_url = opt_string json "explorer_url" in
  let* created_at = opt_int64 json "created_at" in
  let* completed_at = opt_int64 json "completed_at" in
  Ok
    {
      withdrawal_id;
      status;
      is_final;
      is_test;
      amount;
      fee;
      currency;
      network;
      destination_address;
      external_order_id;
      tx_hash;
      explorer_url;
      created_at;
      completed_at;
      raw = json;
    }

(* Refunds *)

type refund_mode = Full | Overpayment

let refund_mode_to_string = function Full -> "full" | Overpayment -> "overpayment"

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

let default_refund_list_params =
  {
    limit = None;
    cursor = None;
    invoice_id = None;
    created_from = None;
    created_to = None;
    statuses = [];
  }

type refund_simulation_status =
  | Refund_completed
  | Refund_failed
  | Refund_cancelled

let refund_sim_to_string = function
  | Refund_completed -> "completed"
  | Refund_failed -> "failed"
  | Refund_cancelled -> "cancelled"

let decode_refund json =
  let* withdrawal_id = req_string json "withdrawal_id" in
  let* invoice_id = req_string json "invoice_id" in
  let* mode = req_string json "mode" in
  let* external_order_id = opt_string json "external_order_id" in
  let* status = req_string json "status" in
  let* is_final = opt_bool ~default:false json "is_final" in
  let* is_test = opt_bool ~default:false json "is_test" in
  let* amount = req_string json "amount" in
  let* fee = opt_string json "fee" in
  let* currency = req_string json "currency" in
  let* network = req_string json "network" in
  let* destination_address = opt_string json "destination_address" in
  let* first_sender = req_string json "first_sender" in
  let* tx_hash = opt_string json "tx_hash" in
  let* explorer_url = opt_string json "explorer_url" in
  let* created_at = req_int64 json "created_at" in
  let* completed_at = opt_int64 json "completed_at" in
  let* refund_type = opt_string json "type" in
  let* project_id = opt_string json "project_id" in
  Ok
    {
      withdrawal_id;
      invoice_id;
      mode;
      external_order_id;
      status;
      is_final;
      is_test;
      amount;
      fee;
      currency;
      network;
      destination_address;
      first_sender;
      tx_hash;
      explorer_url;
      created_at;
      completed_at;
      refund_type;
      project_id;
      raw = json;
    }

(* Payment Channels & Deposits *)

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

let default_payment_channel_list_params =
  {
    limit = None;
    cursor = None;
    project_id = None;
    external_id = None;
    status = None;
  }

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

let default_deposit_list_params =
  { limit = None; cursor = None; payment_channel_id = None; status = None }

let decode_channel_token json =
  let* symbol = req_string json "symbol" in
  let* minimum_deposit = opt_string json "minimum_deposit" in
  Ok { symbol; minimum_deposit }

let decode_channel_network json =
  let* network = req_string json "network" in
  let* status = req_string json "status" in
  let* address = opt_string json "address" in
  let* tokens =
    match Json.member "tokens" json with
    | None | Some Json.Null -> Ok []
    | Some (Json.Array xs) -> decode_list decode_channel_token xs
    | Some _ -> Error (Decode_error "Invalid payment_channel.networks[].tokens")
  in
  Ok { network; status; address; tokens }

let decode_payment_channel json =
  let* id = req_string json "id" in
  let* project_id = opt_string json "project_id" in
  let* external_id = req_string json "external_id" in
  let* status = req_string json "status" in
  let* is_fully_provisioned =
    opt_bool ~default:false json "is_fully_provisioned"
  in
  let* is_test = opt_bool ~default:false json "is_test" in
  let* networks =
    match Json.member "networks" json with
    | None | Some Json.Null -> Ok []
    | Some (Json.Array xs) -> decode_list decode_channel_network xs
    | Some _ -> Error (Decode_error "Invalid payment_channel.networks")
  in
  let* created_at = opt_int64 json "created_at" in
  Ok
    {
      id;
      project_id;
      external_id;
      status;
      is_fully_provisioned;
      is_test;
      networks;
      created_at;
      raw = json;
    }

let decode_payment_channel_deposit json =
  let* id = req_string json "id" in
  let* payment_channel_id = opt_string json "payment_channel_id" in
  let* status = req_string json "status" in
  let* is_final = opt_bool ~default:false json "is_final" in
  let* is_test = opt_bool ~default:false json "is_test" in
  let* network = req_string json "network" in
  let* currency = req_string json "currency" in
  let* gross = req_string json "gross" in
  let* fee = opt_string json "fee" in
  let* net = opt_string json "net" in
  let* source_address = opt_string json "source_address" in
  let* destination_address = opt_string json "destination_address" in
  let* contract_address = opt_string json "contract_address" in
  let* tx_hash = opt_string json "tx_hash" in
  Ok
    {
      id;
      payment_channel_id;
      status;
      is_final;
      is_test;
      network;
      currency;
      gross;
      fee;
      net;
      source_address;
      destination_address;
      contract_address;
      tx_hash;
      raw = json;
    }

(* Merchant API v1 Operations *)

let get_time client =
  let* json =
    request_json client ~meth:"GET" ~path:"/v1/time" ~authenticated:false ()
  in
  decode_server_time json

let validate_invoice_product (prod : invoice_product) =
  let title = String.trim prod.title in
  if Signing.has_nul prod.title || title = "" || String.length title > 200 then
    Error
      (Validation_error
         "products[].title must be 1..200 characters without NUL bytes.")
  else if prod.quantity < 1 then
    Error (Validation_error "products[].quantity must be at least 1.")
  else
    match
      Constants.validate_decimal_string ~allow_zero:true ~max_decimals:18
        prod.unit_amount
    with
    | Error msg -> Error (Validation_error ("products[].unit_amount: " ^ msg))
    | Ok () -> (
        let desc_res =
          match prod.description with
          | None -> Ok None
          | Some d ->
              if Signing.has_nul d then
                Error
                  (Validation_error
                     "products[].description must not contain NUL bytes.")
              else
                let trimmed = String.trim d in
                if trimmed = "" then Ok None
                else if String.length trimmed > 2000 then
                  Error
                    (Validation_error
                       "products[].description must be at most 2000 characters.")
                else Ok (Some trimmed)
        in
        match desc_res with
        | Error _ as err -> err
        | Ok description ->
            let base =
              [
                ("title", Json.String title);
                ("quantity", Json.Int (Int64.of_int prod.quantity));
                ("unit_amount", Json.String prod.unit_amount);
              ]
            in
            let fields =
              match description with
              | Some d ->
                  ("title", Json.String title)
                  :: ("description", Json.String d)
                  :: [
                       ("quantity", Json.Int (Int64.of_int prod.quantity));
                       ("unit_amount", Json.String prod.unit_amount);
                     ]
              | None -> base
            in
            Ok (Json.Object fields))

let create_invoice client (req : create_invoice_request) =
  let* () = require_payment_key client in
  let* project_id = require_non_empty "project_id" req.project_id in
  let* currency_raw = require_non_empty "currency" req.currency in
  let currency = String.uppercase_ascii currency_raw in
  let* () =
    match Constants.validate_invoice_amount ~currency ~amount:req.amount with
    | Ok () -> Ok ()
    | Error msg -> Error (Validation_error msg)
  in
  let* external_order_id =
    let trimmed_ext = String.trim req.external_order_id in
    if
      Signing.has_nul req.external_order_id
      || trimmed_ext = ""
      || String.length trimmed_ext > 128
      || has_prefix ~prefix:"wgt_" trimmed_ext
    then
      Error
        (Validation_error
           "Parameter 'external_order_id' must be 1..128 characters without NUL bytes and cannot start with 'wgt_'.")
    else Ok trimmed_ext
  in
  let* network =
    match req.network with
    | None -> Ok None
    | Some raw_net ->
        let* net_trimmed = require_non_empty "network" raw_net in
        let net = String.uppercase_ascii net_trimmed in
        if not (Constants.is_accepted_crypto_asset currency) then
          Error
            (Validation_error
               "Parameter 'network' cannot be set for fiat-priced invoices.")
        else if not (Constants.is_deposit_network net) then
          Error
            (Validation_error
               (Printf.sprintf "Unsupported deposit network: %s" net))
        else if not (Constants.is_supported_deposit_pair ~currency ~network:net)
        then
          Error
            (Validation_error
               (Printf.sprintf "Asset %s is not supported on deposit network %s."
                  currency net))
        else Ok (Some net)
  in
  let* () =
    match req.customer_fee_percent with
    | Some pct when pct < 0 || pct > 100 ->
        Error
          (Validation_error
             "Parameter 'customer_fee_percent' must be between 0 and 100.")
    | _ -> Ok ()
  in
  let* client_id =
    match req.client_id with
    | None -> Ok None
    | Some cid ->
        if Signing.has_nul cid then
          Error (Validation_error "Parameter 'client_id' must not contain NUL bytes.")
        else
          let trimmed = String.trim cid in
          if trimmed = "" then Ok None
          else if String.length trimmed > 200 then
            Error
              (Validation_error "Parameter 'client_id' must be at most 200 characters.")
          else Ok (Some trimmed)
  in
  let* products_json =
    match req.products with
    | None -> Ok None
    | Some items ->
        let count = List.length items in
        if count < 1 || count > 50 then
          Error
            (Validation_error
               "Parameter 'products' must contain between 1 and 50 items.")
        else
          let* encoded = decode_list validate_invoice_product items in
          Ok (Some (Json.Array encoded))
  in
  let fields =
    List.filter_map Fun.id
      [
        Some ("project_id", Json.String project_id);
        Some ("amount", Json.String req.amount);
        Some ("currency", Json.String currency);
        Some ("external_order_id", Json.String external_order_id);
        Option.map (fun n -> ("network", Json.String n)) network;
        Option.map
          (fun p -> ("customer_fee_percent", Json.Int (Int64.of_int p)))
          req.customer_fee_percent;
        Option.map (fun c -> ("client_id", Json.String c)) client_id;
        Option.map (fun ps -> ("products", ps)) products_json;
      ]
  in
  let* json =
    request_json client ~meth:"POST" ~path:"/v1/invoices"
      ~body:(Json.Object fields) ()
  in
  decode_invoice json

let get_invoice client invoice_id =
  let* () = require_payment_key client in
  let* clean_id = require_path_id "invoice_id" invoice_id in
  let path = "/v1/invoices/" ^ Signing.encode_path_segment clean_id in
  let* json = request_json client ~meth:"GET" ~path () in
  decode_invoice json

let validate_status_list statuses =
  let seen = Hashtbl.create 8 in
  let rec loop acc = function
    | [] -> Ok (List.rev acc)
    | s :: rest ->
        let* clean = require_non_empty "status" s in
        if Hashtbl.mem seen clean then
          Error
            (Validation_error (Printf.sprintf "Duplicate status filter: %s" clean))
        else (
          Hashtbl.add seen clean ();
          loop (("status", clean) :: acc) rest)
  in
  loop [] statuses

let list_invoices client ?(params = default_invoice_list_params) () =
  let* () = require_payment_key client in
  let* lim = validate_limit params.limit in
  let* cur = optional_non_empty "cursor" params.cursor in
  let* ext = optional_non_empty "external_order_id" params.external_order_id in
  let* prj = optional_non_empty "project_id" params.project_id in
  let* cfrom =
    match params.created_from with
    | None -> Ok None
    | Some v when v >= 0L -> Ok (Some ("created_from", Int64.to_string v))
    | Some _ -> Error (Validation_error "Parameter 'created_from' must be non-negative.")
  in
  let* cto =
    match params.created_to with
    | None -> Ok None
    | Some v when v >= 0L -> Ok (Some ("created_to", Int64.to_string v))
    | Some _ -> Error (Validation_error "Parameter 'created_to' must be non-negative.")
  in
  let* status_pairs = validate_status_list params.statuses in
  let query =
    List.filter_map Fun.id
      [
        lim;
        Option.map (fun v -> ("cursor", v)) cur;
        Option.map (fun v -> ("external_order_id", v)) ext;
        Option.map (fun v -> ("project_id", v)) prj;
        cfrom;
        cto;
      ]
    @ status_pairs
  in
  let* json = request_json client ~meth:"GET" ~path:"/v1/invoices" ~query () in
  decode_cursor_page decode_invoice json

let cancel_invoice client ~invoice_id ~reason =
  let* () = require_payment_key client in
  let* clean_id = require_path_id "invoice_id" invoice_id in
  let trimmed_reason = String.trim reason in
  let* () =
    if
      Signing.has_nul reason
      || trimmed_reason = ""
      || String.length trimmed_reason > 500
    then
      Error
        (Validation_error
           "Parameter 'reason' must be 1..500 characters without NUL bytes.")
    else Ok ()
  in
  let path = "/v1/invoices/" ^ Signing.encode_path_segment clean_id ^ "/cancel" in
  let body = Json.Object [ ("reason", Json.String trimmed_reason) ] in
  let* json = request_json client ~meth:"POST" ~path ~body () in
  decode_invoice json

let confirm_invoice_payment client ~invoice_id ~currency ~network =
  let* () = require_payment_key client in
  let* clean_id = require_path_id "invoice_id" invoice_id in
  let* cur_raw = require_non_empty "currency" currency in
  let* net_raw = require_non_empty "network" network in
  let clean_cur = String.uppercase_ascii cur_raw in
  let clean_net = String.uppercase_ascii net_raw in
  if not (Constants.is_supported_deposit_pair ~currency:clean_cur ~network:clean_net)
  then
    Error
      (Validation_error
         (Printf.sprintf "Unsupported asset/network deposit pair: %s on %s"
            clean_cur clean_net))
  else
    let path =
      "/v1/invoices/" ^ Signing.encode_path_segment clean_id ^ "/confirm-payment"
    in
    let body =
      Json.Object
        [
          ("currency", Json.String clean_cur);
          ("network", Json.String clean_net);
        ]
    in
    let* json = request_json client ~meth:"POST" ~path ~body () in
    decode_invoice json

let simulate_sandbox_payment client ~invoice_id ~stage =
  let* () = require_payment_sandbox_key client in
  let* clean_id = require_path_id "invoice_id" invoice_id in
  let path =
    "/v1/sandbox/invoices/" ^ Signing.encode_path_segment clean_id
    ^ "/simulate-payment"
  in
  let body =
    Json.Object [ ("stage", Json.String (simulation_stage_to_string stage)) ]
  in
  let* json = request_json client ~meth:"POST" ~path ~body () in
  decode_invoice json

let get_balances client =
  let* () = require_payout_key client in
  let* json = request_json client ~meth:"GET" ~path:"/v1/balances" () in
  let* items =
    match json with
    | Json.Array xs -> Ok xs
    | Json.Object _ -> (
        match Json.member "balances" json with
        | Some (Json.Array xs) -> Ok xs
        | _ -> (
            match Json.member "items" json with
            | Some (Json.Array xs) -> Ok xs
            | _ ->
                Error
                  (Decode_error
                     "Expected JSON array or object with 'balances'/'items' from GET /v1/balances")))
    | _ -> Error (Decode_error "Unexpected JSON type from GET /v1/balances")
  in
  decode_list decode_balance items

let create_withdrawal client (req : create_withdrawal_request) =
  let* () = require_payout_key client in
  let* () =
    match
      Constants.validate_decimal_string ~allow_zero:false ~max_decimals:18
        req.amount
    with
    | Ok () -> Ok ()
    | Error msg -> Error (Validation_error msg)
  in
  let* cur_raw = require_non_empty "currency" req.currency in
  let currency = String.uppercase_ascii cur_raw in
  if not (Constants.is_accepted_crypto_asset currency) then
    Error
      (Validation_error
         (Printf.sprintf "Withdrawals require an accepted crypto asset, got: %s"
            currency))
  else
    let* net_raw = require_non_empty "network" req.network in
    let network = String.uppercase_ascii net_raw in
    if Constants.is_deposit_only_network network then
      Error
        (Validation_error
           (Printf.sprintf
              "Network %s is deposit-only and does not support withdrawals."
              network))
    else if not (Constants.is_withdrawal_network network) then
      Error
        (Validation_error
           (Printf.sprintf "Unsupported withdrawal network: %s" network))
    else if not (Constants.is_supported_withdrawal_pair ~currency ~network) then
      Error
        (Validation_error
           (Printf.sprintf "Withdrawal route %s on %s is not supported."
              currency network))
    else
      let* destination_address =
        require_non_empty "destination_address" req.destination_address
      in
      let* external_order_id =
        require_non_empty "external_order_id" req.external_order_id
      in
      let body =
        Json.Object
          [
            ("amount", Json.String req.amount);
            ("currency", Json.String currency);
            ("network", Json.String network);
            ("destination_address", Json.String destination_address);
            ("external_order_id", Json.String external_order_id);
          ]
      in
      let* json =
        request_json client ~meth:"POST" ~path:"/v1/withdrawals" ~body ()
      in
      decode_withdrawal json

let get_withdrawal client withdrawal_id =
  let* () = require_payout_key client in
  let* clean_id = require_path_id "withdrawal_id" withdrawal_id in
  let path = "/v1/withdrawals/" ^ Signing.encode_path_segment clean_id in
  let* json = request_json client ~meth:"GET" ~path () in
  decode_withdrawal json

let list_withdrawals client ?(params = default_withdrawal_list_params) () =
  let* () = require_payout_key client in
  let* lim = validate_limit params.limit in
  let* cur = optional_non_empty "cursor" params.cursor in
  let* ext = optional_non_empty "external_order_id" params.external_order_id in
  let* currency = optional_non_empty "currency" params.currency in
  let* network = optional_non_empty "network" params.network in
  let* status_pairs = validate_status_list params.statuses in
  let query =
    List.filter_map Fun.id
      [
        lim;
        Option.map (fun v -> ("cursor", v)) cur;
        Option.map (fun v -> ("external_order_id", v)) ext;
        Option.map (fun v -> ("currency", String.uppercase_ascii v)) currency;
        Option.map (fun v -> ("network", String.uppercase_ascii v)) network;
      ]
    @ status_pairs
  in
  let* json =
    request_json client ~meth:"GET" ~path:"/v1/withdrawals" ~query ()
  in
  decode_cursor_page decode_withdrawal json

let cancel_withdrawal client withdrawal_id =
  let* () = require_payout_key client in
  let* clean_id = require_path_id "withdrawal_id" withdrawal_id in
  let path =
    "/v1/withdrawals/" ^ Signing.encode_path_segment clean_id ^ "/cancel"
  in
  let* json = request_json client ~meth:"POST" ~path () in
  decode_withdrawal json

let simulate_sandbox_withdrawal_completion client ~withdrawal_id ~status =
  let* () = require_payout_sandbox_key client in
  let* clean_id = require_path_id "withdrawal_id" withdrawal_id in
  let path =
    "/v1/sandbox/withdrawals/" ^ Signing.encode_path_segment clean_id
    ^ "/simulate-completion"
  in
  let body =
    Json.Object [ ("status", Json.String (withdrawal_sim_to_string status)) ]
  in
  let* json = request_json client ~meth:"POST" ~path ~body () in
  decode_withdrawal json

let create_refund client (req : create_refund_request) =
  let* () = require_payment_key client in
  let* invoice_id = require_non_empty "invoice_id" req.invoice_id in
  let ext_trimmed = String.trim req.external_order_id in
  let* () =
    if
      Signing.has_nul req.external_order_id
      || ext_trimmed = ""
      || String.length ext_trimmed > 200
    then
      Error
        (Validation_error
           "Parameter 'external_order_id' must be 1..200 characters without NUL bytes.")
    else Ok ()
  in
  let body =
    Json.Object
      [
        ("invoice_id", Json.String invoice_id);
        ("mode", Json.String (refund_mode_to_string req.mode));
        ("external_order_id", Json.String ext_trimmed);
      ]
  in
  let* json = request_json client ~meth:"POST" ~path:"/v1/refunds" ~body () in
  decode_refund json

let get_refund client refund_id =
  let* () = require_payment_key client in
  let* clean_id = require_path_id "refund_id" refund_id in
  let path = "/v1/refunds/" ^ Signing.encode_path_segment clean_id in
  let* json = request_json client ~meth:"GET" ~path () in
  decode_refund json

let list_refunds client ?(params = default_refund_list_params) () =
  let* () = require_payment_key client in
  let* lim = validate_limit params.limit in
  let* cur = optional_non_empty "cursor" params.cursor in
  let* inv = optional_non_empty "invoice_id" params.invoice_id in
  let* cfrom = optional_non_empty "created_from" params.created_from in
  let* cto = optional_non_empty "created_to" params.created_to in
  let* status_pairs = validate_status_list params.statuses in
  let query =
    List.filter_map Fun.id
      [
        lim;
        Option.map (fun v -> ("cursor", v)) cur;
        Option.map (fun v -> ("invoice_id", v)) inv;
        Option.map (fun v -> ("created_from", v)) cfrom;
        Option.map (fun v -> ("created_to", v)) cto;
      ]
    @ status_pairs
  in
  let* json = request_json client ~meth:"GET" ~path:"/v1/refunds" ~query () in
  decode_cursor_page decode_refund json

let simulate_sandbox_refund client ~refund_id ~status =
  let* () = require_payment_sandbox_key client in
  let* clean_id = require_path_id "refund_id" refund_id in
  let path =
    "/v1/sandbox/refunds/" ^ Signing.encode_path_segment clean_id ^ "/simulate"
  in
  let body =
    Json.Object [ ("status", Json.String (refund_sim_to_string status)) ]
  in
  let* json = request_json client ~meth:"POST" ~path ~body () in
  decode_refund json

let create_payment_channel client ~project_id ~external_id =
  let* () = require_payment_key client in
  let* clean_project = require_non_empty "project_id" project_id in
  let* clean_ext = require_non_empty "external_id" external_id in
  if String.length clean_ext > 128 then
    Error
      (Validation_error "Parameter 'external_id' must be at most 128 characters.")
  else
    let body =
      Json.Object
        [
          ("project_id", Json.String clean_project);
          ("external_id", Json.String clean_ext);
        ]
    in
    let* json =
      request_json client ~meth:"POST" ~path:"/v1/payment-channels" ~body ()
    in
    decode_payment_channel json

let get_payment_channel client channel_id =
  let* () = require_payment_key client in
  let* clean_id = require_path_id "channel_id" channel_id in
  let path = "/v1/payment-channels/" ^ Signing.encode_path_segment clean_id in
  let* json = request_json client ~meth:"GET" ~path () in
  decode_payment_channel json

let list_payment_channels client
    ?(params = default_payment_channel_list_params) () =
  let* () = require_payment_key client in
  let* lim = validate_limit params.limit in
  let* cur = optional_non_empty "cursor" params.cursor in
  let* prj = optional_non_empty "project_id" params.project_id in
  let* ext = optional_non_empty "external_id" params.external_id in
  let* st = optional_non_empty "status" params.status in
  let query =
    List.filter_map Fun.id
      [
        lim;
        Option.map (fun v -> ("cursor", v)) cur;
        Option.map (fun v -> ("project_id", v)) prj;
        Option.map (fun v -> ("external_id", v)) ext;
        Option.map (fun v -> ("status", v)) st;
      ]
  in
  let* json =
    request_json client ~meth:"GET" ~path:"/v1/payment-channels" ~query ()
  in
  decode_cursor_page decode_payment_channel json

let block_payment_channel client channel_id =
  let* () = require_payment_key client in
  let* clean_id = require_path_id "channel_id" channel_id in
  let path =
    "/v1/payment-channels/" ^ Signing.encode_path_segment clean_id ^ "/block"
  in
  let* json = request_json client ~meth:"POST" ~path () in
  decode_payment_channel json

let unblock_payment_channel client channel_id =
  let* () = require_payment_key client in
  let* clean_id = require_path_id "channel_id" channel_id in
  let path =
    "/v1/payment-channels/" ^ Signing.encode_path_segment clean_id ^ "/unblock"
  in
  let* json = request_json client ~meth:"POST" ~path () in
  decode_payment_channel json

let get_payment_channel_deposit client deposit_id =
  let* () = require_payment_key client in
  let* clean_id = require_path_id "deposit_id" deposit_id in
  let path =
    "/v1/payment-channel-deposits/" ^ Signing.encode_path_segment clean_id
  in
  let* json = request_json client ~meth:"GET" ~path () in
  decode_payment_channel_deposit json

let list_payment_channel_deposits client ?(params = default_deposit_list_params)
    () =
  let* () = require_payment_key client in
  let* lim = validate_limit params.limit in
  let* cur = optional_non_empty "cursor" params.cursor in
  let* pc_id =
    optional_non_empty "payment_channel_id" params.payment_channel_id
  in
  let* st = optional_non_empty "status" params.status in
  let query =
    List.filter_map Fun.id
      [
        lim;
        Option.map (fun v -> ("cursor", v)) cur;
        Option.map (fun v -> ("payment_channel_id", v)) pc_id;
        Option.map (fun v -> ("status", v)) st;
      ]
  in
  let* json =
    request_json client ~meth:"GET" ~path:"/v1/payment-channel-deposits" ~query
      ()
  in
  decode_cursor_page decode_payment_channel_deposit json
