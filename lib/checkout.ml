(* Hosted Checkout URL builder and strict https://*.paymos.io validator. *)

let validate_invoice_id id =
  let len = String.length id in
  if len = 0 || len > 128 then
    Error "invoice_id must be between 1 and 128 characters"
  else if id = "." || id = ".." then
    Error "invoice_id must not be a dot traversal segment"
  else
    let rec loop i =
      if i >= len then Ok id
      else
        match id.[i] with
        | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '-' -> loop (i + 1)
        | _ ->
            Error
              "invoice_id must contain only ASCII letters, digits, '_' or '-'"
    in
    loop 0

let build_checkout_url ?(embed = false) invoice_id =
  match validate_invoice_id invoice_id with
  | Error _ as err -> err
  | Ok clean_id ->
      let base = Constants.checkout_base_url ^ "/invoice/" ^ clean_id in
      Ok (if embed then base ^ "?embed=true" else base)

let is_valid_rfc1123_label lbl =
  let len = String.length lbl in
  if len = 0 || len > 63 then false
  else
    let is_alnum = function 'a' .. 'z' | '0' .. '9' -> true | _ -> false in
    if not (is_alnum lbl.[0] && is_alnum lbl.[len - 1]) then false
    else
      let rec loop i =
        if i >= len then true
        else
          let c = lbl.[i] in
          if is_alnum c || c = '-' then loop (i + 1) else false
      in
      loop 0

let is_paymos_subdomain_host host =
  let suffix = ".paymos.io" in
  let hlen = String.length host in
  let slen = String.length suffix in
  if hlen <= slen || hlen > 253 then false
  else if String.sub host (hlen - slen) slen <> suffix then false
  else
    let prefix = String.sub host 0 (hlen - slen) in
    let labels = String.split_on_char '.' prefix in
    labels <> [] && List.for_all is_valid_rfc1123_label labels

let secret_prefixes =
  [
    "sk_live_";
    "sk_test_";
    "rk_live_";
    "rk_test_";
    "rs_live_";
    "rs_test_";
    "whsec_";
  ]

let contains_substring ~needle haystack =
  let nlen = String.length needle in
  let hlen = String.length haystack in
  if nlen = 0 || nlen > hlen then false
  else
    let rec loop i =
      if i > hlen - nlen then false
      else if String.sub haystack i nlen = needle then true
      else loop (i + 1)
    in
    loop 0

let has_secret_token s =
  let lower = String.lowercase_ascii s in
  List.exists (fun p -> contains_substring ~needle:p lower) secret_prefixes

let has_encoded_control s =
  let len = String.length s in
  let rec loop i =
    if i >= len then Ok ()
    else if s.[i] = '%' then
      if i + 2 >= len then Error "checkout URL contains truncated percent-encoding"
      else
        let hex_digit = function
          | '0' .. '9' as c -> Some (Char.code c - Char.code '0')
          | 'a' .. 'f' as c -> Some (10 + Char.code c - Char.code 'a')
          | 'A' .. 'F' as c -> Some (10 + Char.code c - Char.code 'A')
          | _ -> None
        in
        match (hex_digit s.[i + 1], hex_digit s.[i + 2]) with
        | Some hi, Some lo ->
            let byte = (hi lsl 4) lor lo in
            if byte <= 0x1F || byte = 0x7F then
              Error "checkout URL must not contain percent-encoded control characters"
            else loop (i + 3)
        | _ -> Error "checkout URL contains malformed percent-encoding"
    else loop (i + 1)
  in
  loop 0

let decode_passes_has_secret s =
  let rec loop n cur =
    if has_secret_token cur then Ok true
    else if n <= 0 then Ok false
    else
      match Signing.percent_decode_strict_utf8 cur with
      | Error _ as err -> err
      | Ok next ->
          if String.equal next cur then Ok false else loop (n - 1) next
  in
  loop 3 s

let validate_checkout_url raw =
  let len = String.length raw in
  if len = 0 then Error "checkout URL must not be empty"
  else if not (Signing.is_ascii raw) then
    Error "checkout URL must contain only ASCII characters"
  else if
    Signing.has_control_or_c1 raw
    || Signing.has_whitespace raw
    || String.contains raw '\\'
    || String.contains raw '#'
    || String.contains raw '@'
  then
    Error
      "checkout URL must not contain whitespace, control characters, userinfo, backslashes, or fragments"
  else if len <= 8 || String.lowercase_ascii (String.sub raw 0 8) <> "https://"
  then Error "checkout URL must use the https:// scheme"
  else
    match has_encoded_control raw with
    | Error _ as err -> err
    | Ok () -> (
        let rest = String.sub raw 8 (len - 8) in
        match String.index_opt rest '/' with
        | None -> Error "checkout URL must include a non-empty path"
        | Some slash_idx -> (
            let authority = String.sub rest 0 slash_idx in
            let path_and_query =
              String.sub rest slash_idx (String.length rest - slash_idx)
            in
            if
              authority = ""
              || String.contains authority ':'
              || String.contains authority '['
              || String.contains authority ']'
              || String.contains authority '%'
            then
              Error
                "checkout URL authority must be a valid *.paymos.io hostname without port or credentials"
            else
              let host = String.lowercase_ascii authority in
              if not (is_paymos_subdomain_host host) then
                Error
                  "checkout URL host must be a valid subdomain of paymos.io (https://*.paymos.io)"
              else
                let path, query =
                  match String.index_opt path_and_query '?' with
                  | None -> (path_and_query, "")
                  | Some q_idx ->
                      ( String.sub path_and_query 0 q_idx,
                        String.sub path_and_query q_idx
                          (String.length path_and_query - q_idx) )
                in
                if path = "/" then
                  Error "checkout URL must include a non-root checkout path"
                else
                  match Signing.validate_request_path path with
                  | Error _ as err -> err
                  | Ok clean_path -> (
                      match decode_passes_has_secret path_and_query with
                      | Error _ as err -> err
                      | Ok true ->
                          Error
                            "checkout URL must not contain API or webhook secrets"
                      | Ok false -> Ok ("https://" ^ host ^ clean_path ^ query))))
