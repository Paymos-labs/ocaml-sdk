(* RFC 9457 ProblemDetails types, parser/serializer, and linear-time secret redactor. *)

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

let error_kind_of_status = function
  | 400 -> Validation
  | 401 -> Authentication
  | 403 -> Permission
  | 404 -> Not_found
  | 409 -> Conflict
  | 410 -> Gone
  | 429 -> Rate_limit
  | 500 -> Server
  | 503 -> Unavailable
  | s when s >= 500 && s <= 599 -> Server
  | s -> Unknown_status s

let error_kind_to_string = function
  | Validation -> "validation"
  | Authentication -> "authentication"
  | Permission -> "permission"
  | Not_found -> "not_found"
  | Conflict -> "conflict"
  | Gone -> "gone"
  | Rate_limit -> "rate_limit"
  | Server -> "server"
  | Unavailable -> "unavailable"
  | Unknown_status s -> Printf.sprintf "http_%d" s

let response_headers () =
  [
    ("Content-Type", "application/problem+json; charset=utf-8");
    ("X-Content-Type-Options", "nosniff");
    ("Cache-Control", "no-store");
  ]

let is_word_char = function
  | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' -> true
  | _ -> false

let is_token_char = function
  | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '-' | '.' -> true
  | _ -> false

let is_auth_cred_char c =
  let code = Char.code c in
  code > 0x20 && code <= 0x7E && c <> '"' && c <> '\'' && c <> ',' && c <> ';'
  && c <> ')' && c <> ']' && c <> '}'

let is_hex_char = function
  | '0' .. '9' | 'a' .. 'f' | 'A' .. 'F' -> true
  | _ -> false

let starts_with_at ~needle s pos =
  let nlen = String.length needle in
  let slen = String.length s in
  if pos + nlen > slen then false
  else
    let rec loop i =
      if i >= nlen then true
      else if s.[pos + i] = needle.[i] then loop (i + 1)
      else false
    in
    loop 0

let starts_with_ci_at ~needle s pos =
  let nlen = String.length needle in
  let slen = String.length s in
  if pos + nlen > slen then false
  else
    let rec loop i =
      if i >= nlen then true
      else if
        Char.lowercase_ascii s.[pos + i] = Char.lowercase_ascii needle.[i]
      then loop (i + 1)
      else false
    in
    loop 0

let redact_token_prefixes =
  [
    "sk_live_";
    "sk_test_";
    "whsec_";
    "pk_live_";
    "pk_test_";
    "rk_live_";
    "rk_test_";
    "rs_live_";
    "rs_test_";
    "sk_";
    "pk_";
    "rk_";
    "rs_";
  ]

let find_matching_prefix s pos =
  let rec loop = function
    | [] -> None
    | p :: rest ->
        if starts_with_at ~needle:p s pos then Some p else loop rest
  in
  loop redact_token_prefixes

(* Linear-time credential & signature redactor (zero regex backtracking). *)
let redact_secrets s =
  let len = String.length s in
  let buf = Buffer.create len in
  let rec loop i =
    if i >= len then Buffer.contents buf
    else
      let at_boundary = i = 0 || not (is_word_char s.[i - 1]) in
      if at_boundary && starts_with_ci_at ~needle:"HMAC-SHA256 " s i then (
        Buffer.add_string buf "HMAC-SHA256 [REDACTED]";
        let j = ref (i + 12) in
        while !j < len && s.[!j] = ' ' do
          incr j
        done;
        while !j < len && is_auth_cred_char s.[!j] do
          incr j
        done;
        loop !j)
      else if at_boundary && starts_with_at ~needle:"v1=" s i then
        let j = ref (i + 3) in
        while !j < len && is_hex_char s.[!j] do
          incr j
        done;
        if !j - (i + 3) >= 16 then (
          Buffer.add_string buf "v1=[REDACTED]";
          loop !j)
        else (
          Buffer.add_char buf s.[i];
          loop (i + 1))
      else if at_boundary then
        match find_matching_prefix s i with
        | Some prefix ->
            let plen = String.length prefix in
            let j = ref (i + plen) in
            while !j < len && is_token_char s.[!j] do
              incr j
            done;
            if !j > i + plen then (
              Buffer.add_string buf prefix;
              Buffer.add_string buf "[REDACTED]";
              loop !j)
            else (
              Buffer.add_char buf s.[i];
              loop (i + 1))
        | None ->
            Buffer.add_char buf s.[i];
            loop (i + 1)
      else (
        Buffer.add_char buf s.[i];
        loop (i + 1))
  in
  loop 0

let parse_field_error = function
  | Json.Object _ as obj ->
      Some
        {
          code = Option.bind (Json.member "code" obj) Json.as_string;
          field = Option.bind (Json.member "field" obj) Json.as_string;
          message =
            Option.map redact_secrets
              (Option.bind (Json.member "message" obj) Json.as_string);
        }
  | _ -> None

let parse ?(status = 500) body =
  let fallback =
    {
      type_uri = "about:blank";
      title = None;
      status;
      detail = None;
      instance = None;
      code = None;
      field = None;
      errors = [];
      kind = error_kind_of_status status;
    }
  in
  match Json.parse body with
  | Ok (Json.Object _ as obj) ->
      let resolved_status =
        match Option.bind (Json.member "status" obj) Json.as_int with
        | Some st when st >= 100 && st <= 599 -> st
        | _ -> status
      in
      let type_uri =
        match Option.bind (Json.member "type" obj) Json.as_string with
        | Some t when String.trim t <> "" -> t
        | _ -> "about:blank"
      in
      let errors =
        match Option.bind (Json.member "errors" obj) Json.as_list with
        | Some items -> List.filter_map parse_field_error items
        | None -> []
      in
      {
        type_uri;
        title =
          Option.map redact_secrets
            (Option.bind (Json.member "title" obj) Json.as_string);
        status = resolved_status;
        detail =
          Option.map redact_secrets
            (Option.bind (Json.member "detail" obj) Json.as_string);
        instance = Option.bind (Json.member "instance" obj) Json.as_string;
        code = Option.bind (Json.member "code" obj) Json.as_string;
        field = Option.bind (Json.member "field" obj) Json.as_string;
        errors;
        kind = error_kind_of_status resolved_status;
      }
  | _ -> fallback

let make ?title ?detail ?instance ?code ?field ?(errors = []) ~status () =
  let type_uri =
    match code with
    | Some c when String.trim c <> "" ->
        "https://paymos.io/docs/errors/codes#" ^ String.trim c
    | _ -> "about:blank"
  in
  {
    type_uri;
    title = Option.map redact_secrets title;
    status;
    detail = Option.map redact_secrets detail;
    instance;
    code;
    field;
    errors;
    kind = error_kind_of_status status;
  }

let field_error_to_json (fe : field_error) =
  let fields =
    List.filter_map Fun.id
      [
        Option.map (fun v -> ("code", Json.String v)) fe.code;
        Option.map (fun v -> ("field", Json.String v)) fe.field;
        Option.map (fun v -> ("message", Json.String v)) fe.message;
      ]
  in
  Json.Object fields

let to_json (p : t) =
  let base =
    [
      Some ("type", Json.String p.type_uri);
      Option.map (fun v -> ("title", Json.String v)) p.title;
      Some ("status", Json.Int (Int64.of_int p.status));
      Option.map (fun v -> ("detail", Json.String v)) p.detail;
      Option.map (fun v -> ("instance", Json.String v)) p.instance;
      Option.map (fun v -> ("code", Json.String v)) p.code;
      Option.map (fun v -> ("field", Json.String v)) p.field;
      (if p.errors = [] then None
       else Some ("errors", Json.Array (List.map field_error_to_json p.errors)));
    ]
  in
  Json.Object (List.filter_map Fun.id base)
