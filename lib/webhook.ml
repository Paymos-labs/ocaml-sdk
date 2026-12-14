(* Fail-closed X-Webhook-Signature verification, dual-secret rotation,
   replay skew protection, and typed webhook event envelope decoding. *)

let default_tolerance_seconds = Constants.default_webhook_tolerance_seconds
let max_signatures_per_header = 16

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

let failure_reason_to_string = function
  | Empty_secret -> "empty_secret"
  | Invalid_tolerance -> "invalid_tolerance"
  | Invalid_clock -> "invalid_clock"
  | Missing_signature -> "missing_signature"
  | Malformed_header -> "malformed_header"
  | Timestamp_skew -> "timestamp_skew"
  | Signature_mismatch -> "signature_mismatch"
  | Invalid_payload -> "invalid_payload"

(* Extracts strictly the single canonical X-Webhook-Signature header.
   Fails closed on absence, duplication, or blank value. *)
let extract_signature_header headers =
  let target = String.lowercase_ascii Constants.header_webhook_signature in
  let matches =
    List.filter_map
      (fun (k, v) ->
        if String.lowercase_ascii (String.trim k) = target then Some v else None)
      headers
  in
  match matches with
  | [] -> Error Missing_signature
  | [ v ] ->
      if String.trim v = "" then Error Missing_signature else Ok v
  | _ -> Error Malformed_header

let is_lower_hex64 s =
  if String.length s <> 64 then false
  else
    let rec loop i =
      if i >= 64 then true
      else
        match s.[i] with
        | '0' .. '9' | 'a' .. 'f' -> loop (i + 1)
        | _ -> false
    in
    loop 0

let parse_signature_header raw_header =
  if String.trim raw_header = "" || Signing.has_control_or_c1 raw_header then
    Error Malformed_header
  else
    let parts = String.split_on_char ',' raw_header in
    let rec loop ts_opt rev_sigs sig_count = function
      | [] -> (
          match (ts_opt, List.rev rev_sigs) with
          | Some timestamp, (_ :: _ as signatures) ->
              Ok { timestamp; signatures }
          | _ -> Error Malformed_header)
      | raw_part :: rest -> (
          let part = String.trim raw_part in
          if part = "" then Error Malformed_header
          else
            match String.index_opt part '=' with
            | None -> Error Malformed_header
            | Some idx -> (
                let key = String.trim (String.sub part 0 idx) in
                let value =
                  String.trim
                    (String.sub part (idx + 1) (String.length part - idx - 1))
                in
                if key = "" || value = "" then Error Malformed_header
                else
                  match key with
                  | "t" -> (
                      if Option.is_some ts_opt then Error Malformed_header
                      else
                        match Signing.parse_canonical_unix_timestamp value with
                        | Ok ts -> loop (Some ts) rev_sigs sig_count rest
                        | Error _ -> Error Malformed_header)
                  | "v1" ->
                      if not (is_lower_hex64 value) then Error Malformed_header
                      else
                        let next_count = sig_count + 1 in
                        if next_count > max_signatures_per_header then
                          Error Malformed_header
                        else loop ts_opt (value :: rev_sigs) next_count rest
                  | _ -> loop ts_opt rev_sigs sig_count rest))
    in
    loop None [] 0 parts

let validate_secret secret =
  if String.trim secret = "" || Signing.has_control_or_c1 secret then
    Error "webhook secret must be non-empty and contain no control characters"
  else Ok secret

let sign_payload ~secret ~timestamp ~raw_body =
  match validate_secret secret with
  | Error _ as err -> err
  | Ok clean_secret -> (
      match Signing.validate_timestamp_int64 timestamp with
      | Error _ as err -> err
      | Ok ts_str ->
          let payload = ts_str ^ "." ^ raw_body in
          Ok (Hmac.sha256_hex ~key:clean_secret ~message:payload))

let build_signature_header ~secret ?secondary_secret ~timestamp ~raw_body () =
  match sign_payload ~secret ~timestamp ~raw_body with
  | Error _ as err -> err
  | Ok sig1 -> (
      let base = Printf.sprintf "t=%Ld,v1=%s" timestamp sig1 in
      match secondary_secret with
      | None -> Ok base
      | Some sec -> (
          match sign_payload ~secret:sec ~timestamp ~raw_body with
          | Error _ as err -> err
          | Ok sig2 -> Ok (base ^ ",v1=" ^ sig2)))

let fail_result ?timestamp ?(signature_count = 0) ?skew_seconds reason message =
  {
    valid = false;
    reason = Some reason;
    message;
    timestamp;
    matched_index = None;
    matched_secret_index = None;
    signature_count;
    skew_seconds;
  }

let verify_detailed
    ?(tolerance_seconds = default_tolerance_seconds)
    ?now
    ?secondary_secret
    ~raw_body
    ~signature_header
    ~secret
    () =
  let secrets_check =
    match validate_secret secret with
    | Error _ -> Error Empty_secret
    | Ok primary -> (
        match secondary_secret with
        | None -> Ok [ primary ]
        | Some sec -> (
            match validate_secret sec with
            | Error _ -> Error Empty_secret
            | Ok secondary -> Ok [ primary; secondary ]))
  in
  match secrets_check with
  | Error reason ->
      fail_result reason "Webhook signing secret is not configured."
  | Ok secrets ->
      if
        tolerance_seconds < Constants.min_webhook_tolerance_seconds
        || tolerance_seconds > Constants.max_webhook_tolerance_seconds
      then
        fail_result Invalid_tolerance
          "Webhook tolerance must be between 0 and 86400 seconds."
      else
        let now_sec =
          match now with Some n -> n | None -> Int64.of_float (Unix.time ())
        in
        if now_sec < 1L || now_sec > Constants.max_unix_timestamp then
          fail_result Invalid_clock
            "Reference Unix timestamp must be a positive integer."
        else if String.trim signature_header = "" then
          fail_result Missing_signature "Missing X-Webhook-Signature header."
        else
          match parse_signature_header signature_header with
          | Error _ ->
              fail_result Malformed_header
                "Malformed X-Webhook-Signature header."
          | Ok parsed ->
              let ts = parsed.timestamp in
              let sigs = parsed.signatures in
              let sig_count = List.length sigs in
              let skew =
                if now_sec >= ts then Int64.sub now_sec ts
                else Int64.sub ts now_sec
              in
              if skew > Int64.of_int tolerance_seconds then
                fail_result ~timestamp:ts ~signature_count:sig_count
                  ~skew_seconds:skew Timestamp_skew
                  "Webhook timestamp is outside the allowed replay window."
              else
                let signed_payload = Int64.to_string ts ^ "." ^ raw_body in
                let expected_digests =
                  List.mapi
                    (fun s_idx sec ->
                      ( s_idx,
                        Hmac.sha256_bytes ~key:sec ~message:signed_payload ))
                    secrets
                in
                (* Evaluate ALL (candidate, secret) pairs without short-circuiting. *)
                let matched_pair, _ =
                  List.fold_left
                    (fun (found, cand_idx) cand_hex ->
                      let cand_bytes =
                        match Sha256.of_lower_hex cand_hex with
                        | Ok b -> b
                        | Error _ -> ""
                      in
                      let found' =
                        List.fold_left
                          (fun acc (sec_idx, expected_bytes) ->
                            let is_match =
                              String.length cand_bytes = 32
                              && Hmac.equal_constant_time cand_bytes
                                   expected_bytes
                            in
                            match acc with
                            | Some _ -> acc
                            | None ->
                                if is_match then Some (cand_idx, sec_idx)
                                else None)
                          found expected_digests
                      in
                      (found', cand_idx + 1))
                    (None, 0) sigs
                in
                match matched_pair with
                | Some (cand_idx, sec_idx) ->
                    {
                      valid = true;
                      reason = None;
                      message = "";
                      timestamp = Some ts;
                      matched_index = Some cand_idx;
                      matched_secret_index = Some sec_idx;
                      signature_count = sig_count;
                      skew_seconds = Some skew;
                    }
                | None ->
                    fail_result ~timestamp:ts ~signature_count:sig_count
                      ~skew_seconds:skew Signature_mismatch
                      "Webhook signature does not match payload."

let verify
    ?(tolerance_seconds = default_tolerance_seconds)
    ?now
    ?secondary_secret
    ~raw_body
    ~signature_header
    ~secret
    () =
  let res =
    verify_detailed ~tolerance_seconds ?now ?secondary_secret ~raw_body
      ~signature_header ~secret ()
  in
  res.valid

let decode_event_envelope ~raw_body json =
  match json with
  | Json.Object _ -> (
      let event_id =
        match Json.member "event_id" json with
        | Some (Json.String s) when String.trim s <> "" -> Some s
        | _ -> None
      in
      let event_type =
        match Json.member "event_type" json with
        | Some (Json.String s) when String.trim s <> "" -> Some s
        | _ -> None
      in
      let version =
        match Json.member "version" json with
        | Some (Json.Int n) when n >= 1L && n <= Int64.of_int max_int ->
            Some (Int64.to_int n)
        | _ -> None
      in
      let occurred_at =
        match Json.member "occurred_at" json with
        | Some (Json.Int n) when n >= 0L -> Some n
        | _ -> None
      in
      let data =
        match Json.member "data" json with
        | Some (Json.Object _ as d) -> Some d
        | _ -> None
      in
      match (event_id, event_type, version, occurred_at, data) with
      | ( Some event_id,
          Some event_type,
          Some version,
          Some occurred_at,
          Some data ) ->
          Ok { event_id; event_type; version; occurred_at; data; raw_body }
      | _ ->
          Error
            "Webhook event envelope is missing required fields or has invalid types.")
  | _ -> Error "Webhook payload must be a JSON object."

let verify_and_parse
    ?(tolerance_seconds = default_tolerance_seconds)
    ?now
    ?secondary_secret
    ~raw_body
    ~signature_header
    ~secret
    () =
  let res =
    verify_detailed ~tolerance_seconds ?now ?secondary_secret ~raw_body
      ~signature_header ~secret ()
  in
  if not res.valid then Error res
  else
    match
      Json.parse ~max_depth:Constants.max_json_depth
        ~max_bytes:Constants.max_json_bytes ~reject_duplicate_keys:true raw_body
    with
    | Error _ ->
        Error
          (fail_result ?timestamp:res.timestamp
             ~signature_count:res.signature_count
             ?skew_seconds:res.skew_seconds Invalid_payload
             "Webhook body is not valid UTF-8 JSON.")
    | Ok json -> (
        match decode_event_envelope ~raw_body json with
        | Ok ev -> Ok ev
        | Error msg ->
            Error
              (fail_result ?timestamp:res.timestamp
                 ~signature_count:res.signature_count
                 ?skew_seconds:res.skew_seconds Invalid_payload msg))

let has_prefix ~prefix s =
  let plen = String.length prefix in
  String.length s >= plen && String.sub s 0 plen = prefix

let classify_event ev =
  if has_prefix ~prefix:"invoice." ev.event_type then Invoice_event ev
  else if has_prefix ~prefix:"withdrawal." ev.event_type then Withdrawal_event ev
  else if has_prefix ~prefix:"payment_channel.deposit." ev.event_type then
    Payment_channel_deposit_event ev
  else Unknown_event ev

let event_resource_id ev =
  match classify_event ev with
  | Invoice_event _ ->
      Option.bind (Json.member "invoice_id" ev.data) Json.as_string
  | Withdrawal_event _ ->
      Option.bind (Json.member "withdrawal_id" ev.data) Json.as_string
  | Payment_channel_deposit_event _ ->
      Option.bind (Json.member "id" ev.data) Json.as_string
  | Unknown_event _ -> (
      match Option.bind (Json.member "invoice_id" ev.data) Json.as_string with
      | Some _ as id -> id
      | None -> (
          match
            Option.bind (Json.member "withdrawal_id" ev.data) Json.as_string
          with
          | Some _ as id -> id
          | None -> Option.bind (Json.member "id" ev.data) Json.as_string))

let event_status ev =
  Option.bind (Json.member "status" ev.data) Json.as_string

let event_is_final ev =
  Option.bind (Json.member "is_final" ev.data) Json.as_bool

let event_is_test ev =
  Option.bind (Json.member "is_test" ev.data) Json.as_bool
