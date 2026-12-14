(* Pure OCaml RFC 8259 JSON parser and serializer.
   Enforces strict UTF-8, surrogate pairs, max nesting depth (default 64),
   max payload size (default 4 MiB), no trailing garbage, and finite numbers. *)

type t =
  | Null
  | Bool of bool
  | Int of int64
  | Float of float
  | String of string
  | Array of t list
  | Object of (string * t) list

let default_max_depth = Constants.max_json_depth
let default_max_bytes = Constants.max_json_bytes

let is_valid_utf8 s =
  let len = String.length s in
  let rec loop i =
    if i >= len then true
    else
      let b0 = Char.code s.[i] in
      if b0 <= 0x7F then loop (i + 1)
      else if b0 >= 0xC2 && b0 <= 0xDF then
        if i + 1 < len then
          let b1 = Char.code s.[i + 1] in
          if b1 land 0xC0 = 0x80 then loop (i + 2) else false
        else false
      else if b0 >= 0xE0 && b0 <= 0xEF then
        if i + 2 < len then
          let b1 = Char.code s.[i + 1] in
          let b2 = Char.code s.[i + 2] in
          let ok_b1 =
            if b0 = 0xE0 then b1 >= 0xA0 && b1 <= 0xBF
            else if b0 = 0xED then b1 >= 0x80 && b1 <= 0x9F
            else b1 land 0xC0 = 0x80
          in
          if ok_b1 && b2 land 0xC0 = 0x80 then loop (i + 3) else false
        else false
      else if b0 >= 0xF0 && b0 <= 0xF4 then
        if i + 3 < len then
          let b1 = Char.code s.[i + 1] in
          let b2 = Char.code s.[i + 2] in
          let b3 = Char.code s.[i + 3] in
          let ok_b1 =
            if b0 = 0xF0 then b1 >= 0x90 && b1 <= 0xBF
            else if b0 = 0xF4 then b1 >= 0x80 && b1 <= 0x8F
            else b1 land 0xC0 = 0x80
          in
          if ok_b1 && b2 land 0xC0 = 0x80 && b3 land 0xC0 = 0x80 then
            loop (i + 4)
          else false
        else false
      else false
  in
  loop 0

let add_utf8_codepoint buf cp =
  if cp <= 0x7F then Buffer.add_char buf (Char.chr cp)
  else if cp <= 0x7FF then (
    Buffer.add_char buf (Char.chr (0xC0 lor (cp lsr 6)));
    Buffer.add_char buf (Char.chr (0x80 lor (cp land 0x3F))))
  else if cp <= 0xFFFF then (
    Buffer.add_char buf (Char.chr (0xE0 lor (cp lsr 12)));
    Buffer.add_char buf (Char.chr (0x80 lor ((cp lsr 6) land 0x3F)));
    Buffer.add_char buf (Char.chr (0x80 lor (cp land 0x3F))))
  else (
    Buffer.add_char buf (Char.chr (0xF0 lor (cp lsr 18)));
    Buffer.add_char buf (Char.chr (0x80 lor ((cp lsr 12) land 0x3F)));
    Buffer.add_char buf (Char.chr (0x80 lor ((cp lsr 6) land 0x3F)));
    Buffer.add_char buf (Char.chr (0x80 lor (cp land 0x3F))))

type parser = {
  src : string;
  len : int;
  max_depth : int;
  reject_duplicate_keys : bool;
  mutable pos : int;
}

exception Parse_error of string

let fail p msg =
  raise (Parse_error (Printf.sprintf "JSON parse error at byte %d: %s" p.pos msg))

let skip_ws p =
  while
    p.pos < p.len
    &&
    match p.src.[p.pos] with
    | ' ' | '\t' | '\n' | '\r' -> true
    | _ -> false
  do
    p.pos <- p.pos + 1
  done

let hex_digit_exn p =
  if p.pos >= p.len then fail p "unexpected end of input in \\uXXXX escape";
  let c = p.src.[p.pos] in
  p.pos <- p.pos + 1;
  match c with
  | '0' .. '9' -> Char.code c - Char.code '0'
  | 'a' .. 'f' -> 10 + Char.code c - Char.code 'a'
  | 'A' .. 'F' -> 10 + Char.code c - Char.code 'A'
  | _ -> fail p "invalid hex digit in \\uXXXX escape"

let parse_u4 p =
  let d0 = hex_digit_exn p in
  let d1 = hex_digit_exn p in
  let d2 = hex_digit_exn p in
  let d3 = hex_digit_exn p in
  (d0 lsl 12) lor (d1 lsl 8) lor (d2 lsl 4) lor d3

let parse_string p =
  if p.pos >= p.len || p.src.[p.pos] <> '"' then fail p "expected '\"'";
  p.pos <- p.pos + 1;
  let buf = Buffer.create 32 in
  let rec loop () =
    if p.pos >= p.len then fail p "unterminated string literal";
    let c = p.src.[p.pos] in
    p.pos <- p.pos + 1;
    if c = '"' then Buffer.contents buf
    else if c = '\\' then (
      if p.pos >= p.len then fail p "unterminated escape sequence";
      let esc = p.src.[p.pos] in
      p.pos <- p.pos + 1;
      (match esc with
      | '"' -> Buffer.add_char buf '"'
      | '\\' -> Buffer.add_char buf '\\'
      | '/' -> Buffer.add_char buf '/'
      | 'b' -> Buffer.add_char buf '\b'
      | 'f' -> Buffer.add_char buf '\012'
      | 'n' -> Buffer.add_char buf '\n'
      | 'r' -> Buffer.add_char buf '\r'
      | 't' -> Buffer.add_char buf '\t'
      | 'u' ->
          let u1 = parse_u4 p in
          if u1 >= 0xD800 && u1 <= 0xDBFF then (
            if
              p.pos + 2 > p.len
              || p.src.[p.pos] <> '\\'
              || p.src.[p.pos + 1] <> 'u'
            then fail p "unpaired high UTF-16 surrogate";
            p.pos <- p.pos + 2;
            let u2 = parse_u4 p in
            if u2 < 0xDC00 || u2 > 0xDFFF then
              fail p "invalid low UTF-16 surrogate";
            let cp =
              0x10000 + ((u1 - 0xD800) lsl 10) + (u2 - 0xDC00)
            in
            add_utf8_codepoint buf cp)
          else if u1 >= 0xDC00 && u1 <= 0xDFFF then
            fail p "unexpected lone low UTF-16 surrogate"
          else add_utf8_codepoint buf u1
      | _ -> fail p "invalid escape character");
      loop ())
    else if Char.code c < 0x20 then
      fail p "unescaped control character in string literal"
    else (
      Buffer.add_char buf c;
      loop ())
  in
  loop ()

let parse_number p =
  let start = p.pos in
  if p.pos < p.len && p.src.[p.pos] = '-' then p.pos <- p.pos + 1;
  if p.pos >= p.len then fail p "incomplete number";
  (match p.src.[p.pos] with
  | '0' ->
      p.pos <- p.pos + 1;
      if p.pos < p.len && p.src.[p.pos] >= '0' && p.src.[p.pos] <= '9' then
        fail p "leading zeros are not allowed in JSON numbers"
  | '1' .. '9' ->
      p.pos <- p.pos + 1;
      while p.pos < p.len && p.src.[p.pos] >= '0' && p.src.[p.pos] <= '9' do
        p.pos <- p.pos + 1
      done
  | _ -> fail p "expected digit in number");
  let is_float = ref false in
  if p.pos < p.len && p.src.[p.pos] = '.' then (
    is_float := true;
    p.pos <- p.pos + 1;
    let frac_start = p.pos in
    while p.pos < p.len && p.src.[p.pos] >= '0' && p.src.[p.pos] <= '9' do
      p.pos <- p.pos + 1
    done;
    if p.pos = frac_start then fail p "expected digit after decimal point");
  if p.pos < p.len && (p.src.[p.pos] = 'e' || p.src.[p.pos] = 'E') then (
    is_float := true;
    p.pos <- p.pos + 1;
    if p.pos < p.len && (p.src.[p.pos] = '+' || p.src.[p.pos] = '-') then
      p.pos <- p.pos + 1;
    let exp_start = p.pos in
    while p.pos < p.len && p.src.[p.pos] >= '0' && p.src.[p.pos] <= '9' do
      p.pos <- p.pos + 1
    done;
    if p.pos = exp_start then fail p "expected digit in exponent");
  let raw = String.sub p.src start (p.pos - start) in
  if not !is_float then
    match Int64.of_string_opt raw with
    | Some n -> Int n
    | None -> (
        match Float.of_string_opt raw with
        | Some f when Float.is_finite f -> Float f
        | _ -> fail p "number out of representable range")
  else
    match Float.of_string_opt raw with
    | Some f when Float.is_finite f -> Float f
    | _ -> fail p "non-finite floating point number"

let expect_literal p lit value =
  let l = String.length lit in
  if p.pos + l > p.len || String.sub p.src p.pos l <> lit then
    fail p ("invalid token, expected " ^ lit);
  p.pos <- p.pos + l;
  value

let rec parse_value p depth =
  skip_ws p;
  if p.pos >= p.len then fail p "unexpected end of input";
  match p.src.[p.pos] with
  | 'n' -> expect_literal p "null" Null
  | 't' -> expect_literal p "true" (Bool true)
  | 'f' -> expect_literal p "false" (Bool false)
  | '"' -> String (parse_string p)
  | '-' | '0' .. '9' -> parse_number p
  | '[' -> parse_array p (depth + 1)
  | '{' -> parse_object p (depth + 1)
  | _ -> fail p "unexpected character"

and parse_array p depth =
  if depth > p.max_depth then
    fail p (Printf.sprintf "maximum nesting depth (%d) exceeded" p.max_depth);
  p.pos <- p.pos + 1;
  skip_ws p;
  if p.pos < p.len && p.src.[p.pos] = ']' then (
    p.pos <- p.pos + 1;
    Array [])
  else
    let rec loop acc =
      let v = parse_value p depth in
      skip_ws p;
      if p.pos >= p.len then fail p "unterminated array";
      match p.src.[p.pos] with
      | ',' ->
          p.pos <- p.pos + 1;
          loop (v :: acc)
      | ']' ->
          p.pos <- p.pos + 1;
          Array (List.rev (v :: acc))
      | _ -> fail p "expected ',' or ']' in array"
    in
    loop []

and parse_object p depth =
  if depth > p.max_depth then
    fail p (Printf.sprintf "maximum nesting depth (%d) exceeded" p.max_depth);
  p.pos <- p.pos + 1;
  skip_ws p;
  if p.pos < p.len && p.src.[p.pos] = '}' then (
    p.pos <- p.pos + 1;
    Object [])
  else
    let seen = Hashtbl.create 8 in
    let rec loop acc =
      skip_ws p;
      if p.pos >= p.len || p.src.[p.pos] <> '"' then
        fail p "expected string key in object";
      let key = parse_string p in
      if p.reject_duplicate_keys && Hashtbl.mem seen key then
        fail p (Printf.sprintf "duplicate object key: %S" key);
      if p.reject_duplicate_keys then Hashtbl.add seen key ();
      skip_ws p;
      if p.pos >= p.len || p.src.[p.pos] <> ':' then
        fail p "expected ':' after object key";
      p.pos <- p.pos + 1;
      let v = parse_value p depth in
      skip_ws p;
      if p.pos >= p.len then fail p "unterminated object";
      match p.src.[p.pos] with
      | ',' ->
          p.pos <- p.pos + 1;
          loop ((key, v) :: acc)
      | '}' ->
          p.pos <- p.pos + 1;
          Object (List.rev ((key, v) :: acc))
      | _ -> fail p "expected ',' or '}' in object"
    in
    loop []

let parse
    ?(max_depth = default_max_depth)
    ?(max_bytes = default_max_bytes)
    ?(reject_duplicate_keys = false)
    src =
  if max_depth < 1 || max_depth > default_max_depth then
    Error
      (Printf.sprintf "max_depth must be between 1 and %d" default_max_depth)
  else if max_bytes < 1 || max_bytes > default_max_bytes then
    Error
      (Printf.sprintf "max_bytes must be between 1 and %d" default_max_bytes)
  else if String.length src > max_bytes then
    Error
      (Printf.sprintf "JSON payload exceeds maximum size of %d bytes" max_bytes)
  else if not (is_valid_utf8 src) then
    Error "JSON payload is not valid UTF-8"
  else
    let p =
      { src; len = String.length src; max_depth; reject_duplicate_keys; pos = 0 }
    in
    try
      let v = parse_value p 0 in
      skip_ws p;
      if p.pos <> p.len then
        Error (Printf.sprintf "JSON parse error at byte %d: trailing content" p.pos)
      else Ok v
    with Parse_error msg -> Error msg

let encode_string_to_buf buf s =
  Buffer.add_char buf '"';
  String.iter
    (fun c ->
      match c with
      | '"' -> Buffer.add_string buf "\\\""
      | '\\' -> Buffer.add_string buf "\\\\"
      | '\b' -> Buffer.add_string buf "\\b"
      | '\012' -> Buffer.add_string buf "\\f"
      | '\n' -> Buffer.add_string buf "\\n"
      | '\r' -> Buffer.add_string buf "\\r"
      | '\t' -> Buffer.add_string buf "\\t"
      | c when Char.code c < 0x20 ->
          Buffer.add_string buf (Printf.sprintf "\\u%04x" (Char.code c))
      | c -> Buffer.add_char buf c)
    s;
  Buffer.add_char buf '"'

let format_finite_float f =
  if Float.equal f 0.0 then if Float.sign_bit f then "-0.0" else "0.0"
  else
    let s = Printf.sprintf "%.17g" f in
    let len = String.length s in
    if len > 0 && s.[len - 1] = '.' then s ^ "0"
    else if
      (not (String.contains s '.'))
      && (not (String.contains s 'e'))
      && not (String.contains s 'E')
    then s ^ ".0"
    else s

let encode_to_buf buf v =
  let rec go depth = function
    | _ when depth > default_max_depth ->
        Error
          (Printf.sprintf "JSON serialization depth exceeds limit (%d)"
             default_max_depth)
    | Null ->
        Buffer.add_string buf "null";
        Ok ()
    | Bool true ->
        Buffer.add_string buf "true";
        Ok ()
    | Bool false ->
        Buffer.add_string buf "false";
        Ok ()
    | Int n ->
        Buffer.add_string buf (Int64.to_string n);
        Ok ()
    | Float f ->
        if not (Float.is_finite f) then
          Error "cannot encode NaN or Infinity in JSON"
        else (
          Buffer.add_string buf (format_finite_float f);
          Ok ())
    | String s ->
        if not (is_valid_utf8 s) then
          Error "cannot encode invalid UTF-8 string in JSON"
        else (
          encode_string_to_buf buf s;
          Ok ())
    | Array items ->
        Buffer.add_char buf '[';
        let rec loop first = function
          | [] ->
              Buffer.add_char buf ']';
              Ok ()
          | x :: xs -> (
              if not first then Buffer.add_char buf ',';
              match go (depth + 1) x with
              | Ok () -> loop false xs
              | Error _ as err -> err)
        in
        loop true items
    | Object fields ->
        Buffer.add_char buf '{';
        let rec loop first = function
          | [] ->
              Buffer.add_char buf '}';
              Ok ()
          | (k, x) :: xs -> (
              if not (is_valid_utf8 k) then
                Error "cannot encode invalid UTF-8 object key in JSON"
              else (
                if not first then Buffer.add_char buf ',';
                encode_string_to_buf buf k;
                Buffer.add_char buf ':';
                match go (depth + 1) x with
                | Ok () -> loop false xs
                | Error _ as err -> err))
        in
        loop true fields
  in
  go 0 v

let encode v =
  let buf = Buffer.create 128 in
  match encode_to_buf buf v with
  | Ok () -> Ok (Buffer.contents buf)
  | Error _ as err -> err

let to_string v =
  match encode v with
  | Ok s -> s
  | Error msg -> invalid_arg ("Paymos.Json.to_string: " ^ msg)

let member key = function
  | Object fields ->
      let rec find_last acc = function
        | [] -> acc
        | (k, v) :: rest ->
            if k = key then find_last (Some v) rest else find_last acc rest
      in
      find_last None fields
  | _ -> None

let rec at_path path json =
  match path with
  | [] -> Some json
  | key :: rest -> (
      match member key json with
      | Some child -> at_path rest child
      | None -> None)

let as_string = function String s -> Some s | _ -> None
let as_bool = function Bool b -> Some b | _ -> None

let as_int64 = function
  | Int n -> Some n
  | _ -> None

let as_int = function
  | Int n when n >= Int64.of_int min_int && n <= Int64.of_int max_int ->
      Some (Int64.to_int n)
  | _ -> None

let as_float = function
  | Float f -> Some f
  | Int n -> Some (Int64.to_float n)
  | _ -> None

let as_list = function Array xs -> Some xs | _ -> None
let as_object = function Object xs -> Some xs | _ -> None

let rec equal a b =
  match (a, b) with
  | Null, Null -> true
  | Bool x, Bool y -> x = y
  | Int x, Int y -> Int64.equal x y
  | Float x, Float y -> Float.equal x y
  | String x, String y -> String.equal x y
  | Array xs, Array ys ->
      List.length xs = List.length ys && List.for_all2 equal xs ys
  | Object xs, Object ys ->
      List.length xs = List.length ys
      && List.for_all2
           (fun (k1, v1) (k2, v2) -> String.equal k1 k2 && equal v1 v2)
           xs ys
  | _ -> false
