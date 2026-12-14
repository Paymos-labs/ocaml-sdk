(* Canonical Merchant API v1 request signing and RFC 3986 query canonicalization. *)

let has_nul s = String.contains s '\000'

(* Detects ASCII control characters (0x00..0x1F, 0x7F) and UTF-8 C1 control characters (U+0080..U+009F). *)
let has_control_or_c1 s =
  let len = String.length s in
  let rec loop i =
    if i >= len then false
    else
      let b = Char.code s.[i] in
      if b <= 0x1F || b = 0x7F then true
      else if b = 0xC2 && i + 1 < len then
        let b2 = Char.code s.[i + 1] in
        if b2 >= 0x80 && b2 <= 0x9F then true else loop (i + 2)
      else loop (i + 1)
  in
  loop 0

let is_ascii s =
  let len = String.length s in
  let rec loop i =
    if i >= len then true
    else if Char.code s.[i] <= 0x7F then loop (i + 1)
    else false
  in
  loop 0

let is_ascii_space = function ' ' | '\t' | '\n' | '\r' | '\011' | '\012' -> true | _ -> false

let has_whitespace s =
  let len = String.length s in
  let rec loop i =
    if i >= len then false
    else if is_ascii_space s.[i] then true
    else loop (i + 1)
  in
  loop 0

let is_ascii_alpha = function 'a' .. 'z' | 'A' .. 'Z' -> true | _ -> false
let is_ascii_digit = function '0' .. '9' -> true | _ -> false

let parse_canonical_unix_timestamp s =
  let len = String.length s in
  if len = 0 || len > 12 then
    Error "timestamp must be 1 to 12 ASCII digits"
  else if s.[0] < '1' || s.[0] > '9' then
    Error "timestamp must be a positive integer without leading zeros"
  else
    let rec loop i acc =
      if i >= len then
        if acc >= 1L && acc <= Constants.max_unix_timestamp then Ok acc
        else Error "timestamp out of allowed range"
      else
        let c = s.[i] in
        if is_ascii_digit c then
          let d = Int64.of_int (Char.code c - Char.code '0') in
          loop (i + 1) (Int64.add (Int64.mul acc 10L) d)
        else Error "timestamp must contain only ASCII digits"
    in
    loop 0 0L

let validate_timestamp_int64 ts =
  if ts >= 1L && ts <= Constants.max_unix_timestamp then Ok (Int64.to_string ts)
  else Error "timestamp must be between 1 and 999999999999"

let validate_api_key key =
  let len = String.length key in
  if len = 0 then Error "api_key must not be empty"
  else
    let rec loop i =
      if i >= len then Ok key
      else
        let c = key.[i] in
        let code = Char.code c in
        if code >= 0x21 && code <= 0x7E && c <> ':' then loop (i + 1)
        else
          Error
            "api_key must be printable ASCII (0x21..0x7E) without whitespace, colons, or control characters"
    in
    loop 0

let validate_api_secret secret =
  if String.trim secret = "" then Error "api_secret must not be empty or blank"
  else if has_control_or_c1 secret then
    Error "api_secret must not contain control characters"
  else Ok secret

let validate_http_method meth =
  let len = String.length meth in
  if len = 0 then Error "HTTP method must not be empty"
  else
    let rec loop i =
      if i >= len then Ok (String.uppercase_ascii meth)
      else if is_ascii_alpha meth.[i] then loop (i + 1)
      else Error "HTTP method must contain only ASCII letters"
    in
    loop 0

let is_unreserved_rfc3986 = function
  | 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9' | '-' | '.' | '_' | '~' -> true
  | _ -> false

let percent_encode_rfc3986 s =
  let hex = "0123456789ABCDEF" in
  let len = String.length s in
  let buf = Buffer.create len in
  for i = 0 to len - 1 do
    let c = s.[i] in
    if is_unreserved_rfc3986 c then Buffer.add_char buf c
    else
      let code = Char.code c in
      Buffer.add_char buf '%';
      Buffer.add_char buf hex.[code lsr 4];
      Buffer.add_char buf hex.[code land 0x0F]
  done;
  Buffer.contents buf

let encode_path_segment seg = percent_encode_rfc3986 seg

let hex_val = function
  | '0' .. '9' as c -> Some (Char.code c - Char.code '0')
  | 'a' .. 'f' as c -> Some (10 + Char.code c - Char.code 'a')
  | 'A' .. 'F' as c -> Some (10 + Char.code c - Char.code 'A')
  | _ -> None

let percent_decode_strict_utf8 raw =
  let len = String.length raw in
  let buf = Buffer.create len in
  let rec loop i =
    if i >= len then
      let decoded = Buffer.contents buf in
      if Json.is_valid_utf8 decoded then Ok decoded
      else Error "component contains invalid UTF-8 percent-encoding"
    else if raw.[i] = '%' then
      if i + 2 >= len then Error "truncated percent-encoding sequence"
      else
        match (hex_val raw.[i + 1], hex_val raw.[i + 2]) with
        | Some hi, Some lo ->
            Buffer.add_char buf (Char.chr ((hi lsl 4) lor lo));
            loop (i + 3)
        | _ -> Error "malformed percent-encoding sequence"
    else (
      Buffer.add_char buf raw.[i];
      loop (i + 1))
  in
  loop 0

let validate_request_path path =
  let len = String.length path in
  if len = 0 then Error "request path must not be empty"
  else if not (is_ascii path) then Error "request path must be ASCII"
  else if path.[0] <> '/' then Error "request path must start with '/'"
  else if len >= 2 && path.[1] = '/' then
    Error "request path must not start with '//'"
  else if
    has_control_or_c1 path
    || has_whitespace path
    || String.contains path '?'
    || String.contains path '#'
    || String.contains path '\\'
  then
    Error
      "request path must not contain '?', '#', '\\', whitespace, or control characters"
  else
    let segments = String.split_on_char '/' path in
    let rec check = function
      | [] -> Ok path
      | seg :: rest ->
          if seg = "." || seg = ".." then
            Error "request path must not contain dot traversal segments"
          else
            match percent_decode_strict_utf8 seg with
            | Error _ as err -> err
            | Ok decoded ->
                if
                  decoded = "."
                  || decoded = ".."
                  || String.contains decoded '/'
                  || String.contains decoded '\\'
                  || has_nul decoded
                  || has_control_or_c1 decoded
                then
                  Error
                    "request path contains disallowed percent-encoded traversal, separator, or control characters"
                else check rest
    in
    check segments

let canonicalize_query pairs =
  match pairs with
  | [] -> Ok ""
  | _ ->
      let rec encode_all acc = function
        | [] -> Ok acc
        | (k, v) :: rest ->
            if k = "" then Error "query parameter key must not be empty"
            else if
              has_nul k
              || has_control_or_c1 k
              || has_nul v
              || has_control_or_c1 v
            then Error "query parameter must not contain control characters"
            else
              let ek = percent_encode_rfc3986 k in
              let ev = percent_encode_rfc3986 v in
              encode_all ((ek, ev) :: acc) rest
      in
      (match encode_all [] pairs with
      | Error _ as err -> err
      | Ok encoded ->
          let sorted =
            List.sort
              (fun (k1, v1) (k2, v2) ->
                let c = String.compare k1 k2 in
                if c <> 0 then c else String.compare v1 v2)
              encoded
          in
          let joined =
            String.concat "&" (List.map (fun (k, v) -> k ^ "=" ^ v) sorted)
          in
          Ok ("?" ^ joined))

let canonicalize_raw_query raw =
  if raw = "" then Ok ""
  else if has_control_or_c1 raw || has_whitespace raw || String.contains raw '#'
  then Error "query string contains disallowed whitespace, '#', or control characters"
  else
    let body =
      if raw.[0] = '?' then String.sub raw 1 (String.length raw - 1) else raw
    in
    if body = "" then Error "query string must not be a bare '?'"
    else
      let parts = String.split_on_char '&' body in
      let rec parse_parts acc = function
        | [] -> Ok (List.rev acc)
        | part :: rest ->
            if part = "" then Error "query string contains an empty parameter segment"
            else
              let raw_k, raw_v =
                match String.index_opt part '=' with
                | None -> (part, "")
                | Some idx ->
                    ( String.sub part 0 idx,
                      String.sub part (idx + 1) (String.length part - idx - 1) )
              in
              if raw_k = "" then Error "query parameter key must not be empty"
              else
                match
                  ( percent_decode_strict_utf8 raw_k,
                    percent_decode_strict_utf8 raw_v )
                with
                | Ok k, Ok v -> parse_parts ((k, v) :: acc) rest
                | (Error _ as err), _ | _, (Error _ as err) -> err
      in
      match parse_parts [] parts with
      | Error _ as err -> err
      | Ok pairs -> canonicalize_query pairs

let normalize_query_string raw =
  if raw = "" then Ok ""
  else if
    not (is_ascii raw)
    || has_control_or_c1 raw
    || has_whitespace raw
    || String.contains raw '#'
  then Error "query string must be ASCII without whitespace, '#', or control characters"
  else
    let body =
      if raw.[0] = '?' then String.sub raw 1 (String.length raw - 1) else raw
    in
    if body = "" || body.[0] = '?' then
      Error "query string must not be empty or start with '??'"
    else Ok ("?" ^ body)

(* Empty body hashes to the empty string "", NEVER sha256("") = e3b0c442... *)
let body_hash body = if body = "" then "" else Sha256.digest_hex body

type signed_request = {
  authorization : string;
  timestamp : string;
  signature : string;
  canonical_string : string;
  body_hash : string;
  headers : (string * string) list;
}

let build_canonical_string ~timestamp ~meth ~path ?(query = "") ?(body = "") () =
  match parse_canonical_unix_timestamp timestamp with
  | Error _ as err -> err
  | Ok _ -> (
      match validate_http_method meth with
      | Error _ as err -> err
      | Ok upper_meth -> (
          match validate_request_path path with
          | Error _ as err -> err
          | Ok clean_path -> (
              match normalize_query_string query with
              | Error _ as err -> err
              | Ok clean_query ->
                  let bh = body_hash body in
                  Ok
                    (Printf.sprintf "%s\n%s\n%s\n%s\n%s" timestamp upper_meth
                       clean_path clean_query bh))))

let sign_request
    ~api_key
    ~api_secret
    ~timestamp
    ~meth
    ~path
    ?query
    ?query_params
    ?(body = "")
    ?(user_agent = Constants.default_user_agent)
    () =
  if String.trim user_agent = "" || has_control_or_c1 user_agent then
    Error "user_agent must be non-empty and contain no control characters"
  else
    match (validate_api_key api_key, validate_api_secret api_secret) with
    | (Error _ as err), _ | _, (Error _ as err) -> err
    | Ok clean_key, Ok clean_secret -> (
        let resolved_query =
          match (query, query_params) with
          | Some _, Some _ ->
              Error "specify either ~query or ~query_params, not both"
          | Some q, None -> normalize_query_string q
          | None, Some pairs -> canonicalize_query pairs
          | None, None -> Ok ""
        in
        match resolved_query with
        | Error _ as err -> err
        | Ok clean_query -> (
            match
              build_canonical_string ~timestamp ~meth ~path ~query:clean_query
                ~body ()
            with
            | Error _ as err -> err
            | Ok canonical_string ->
                let bh = body_hash body in
                let signature =
                  Hmac.sha256_base64 ~key:clean_secret ~message:canonical_string
                in
                let authorization =
                  Printf.sprintf "HMAC-SHA256 %s:%s" clean_key signature
                in
                let base_headers =
                  [
                    (Constants.header_authorization, authorization);
                    (Constants.header_request_timestamp, timestamp);
                    ("Accept", "application/json");
                    ("User-Agent", String.trim user_agent);
                  ]
                in
                let headers =
                  if body <> "" then
                    base_headers @ [ ("Content-Type", "application/json") ]
                  else base_headers
                in
                Ok
                  {
                    authorization;
                    timestamp;
                    signature;
                    canonical_string;
                    body_hash = bh;
                    headers;
                  }))
