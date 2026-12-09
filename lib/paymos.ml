(** Official OCaml SDK for the Paymos crypto payment gateway API. *)

module Crypto = struct
  let k =
    [|
      0x428a2f98l; 0x71374491l; 0xb5c0fbcfl; 0xe9b5dba5l;
      0x3956c25bl; 0x59f111f1l; 0x923f82a4l; 0xab1c5ed5l;
      0xd807aa98l; 0x12835b01l; 0x243185bel; 0x550c7dc3l;
      0x72be5d74l; 0x80deb1fel; 0x9bdc06a7l; 0xc19bf174l;
      0xe49b69c1l; 0xefbe4786l; 0x0fc19dc6l; 0x240ca1ccl;
      0x2de92c6fl; 0x4a7484aal; 0x5cb0a9dcl; 0x76f988dal;
      0x983e5152l; 0xa831c66dl; 0xb00327c8l; 0xbf597fc7l;
      0xc6e00bf3l; 0xd5a79147l; 0x06ca6351l; 0x14292967l;
      0x27b70a85l; 0x2e1b2138l; 0x4d2c6dfcl; 0x53380d13l;
      0x650a7354l; 0x766a0abbl; 0x81c2c92el; 0x92722c85l;
      0xa2bfe8a1l; 0xa81a664bl; 0xc24b8b70l; 0xc76c51a3l;
      0xd192e819l; 0xd6990624l; 0xf40e3585l; 0x106aa070l;
      0x19a4c116l; 0x1e376c08l; 0x2748774cl; 0x34b0bcb5l;
      0x391c0cb3l; 0x4ed8aa4al; 0x5b9cca4fl; 0x682e6ff3l;
      0x748f82eel; 0x78a5636fl; 0x84c87814l; 0x8cc70208l;
      0x90befffal; 0xa4506cebl; 0xbef9a3f7l; 0xc67178f2l;
    |]

  let rotr x n = Int32.logor (Int32.shift_right_logical x n) (Int32.shift_left x (32 - n))

  let sha256_raw (msg : string) : string =
    let len = String.length msg in
    let bit_len = Int64.mul (Int64.of_int len) 8L in
    let pad_len =
      let rem = (len + 9) mod 64 in
      if rem = 0 then len + 9 else len + 9 + (64 - rem)
    in
    let buf = Bytes.make pad_len '\x00' in
    Bytes.blit_string msg 0 buf 0 len;
    Bytes.set buf len '\x80';
    for i = 0 to 7 do
      let shift = (7 - i) * 8 in
      let b = Int64.to_int (Int64.logand (Int64.shift_right_logical bit_len shift) 0xffL) in
      Bytes.set buf (pad_len - 8 + i) (Char.chr b)
    done;
    let h =
      [|
        0x6a09e667l; 0xbb67ae85l; 0x3c6ef372l; 0xa54ff53al;
        0x510e527fl; 0x9b05688cl; 0x1f83d9abl; 0x5be0cd19l;
      |]
    in
    let w = Array.make 64 0l in
    let blocks = pad_len / 64 in
    for blk = 0 to blocks - 1 do
      let base = blk * 64 in
      for i = 0 to 15 do
        let off = base + (i * 4) in
        let b0 = Int32.of_int (Char.code (Bytes.get buf off)) in
        let b1 = Int32.of_int (Char.code (Bytes.get buf (off + 1))) in
        let b2 = Int32.of_int (Char.code (Bytes.get buf (off + 2))) in
        let b3 = Int32.of_int (Char.code (Bytes.get buf (off + 3))) in
        w.(i) <-
          Int32.logor
            (Int32.logor (Int32.shift_left b0 24) (Int32.shift_left b1 16))
            (Int32.logor (Int32.shift_left b2 8) b3)
      done;
      for i = 16 to 63 do
        let s0 = Int32.logxor (Int32.logxor (rotr w.(i - 15) 7) (rotr w.(i - 15) 18)) (Int32.shift_right_logical w.(i - 15) 3) in
        let s1 = Int32.logxor (Int32.logxor (rotr w.(i - 2) 17) (rotr w.(i - 2) 19)) (Int32.shift_right_logical w.(i - 2) 10) in
        w.(i) <- Int32.add (Int32.add (Int32.add w.(i - 16) s0) w.(i - 7)) s1
      done;
      let a = ref h.(0)
      and b = ref h.(1)
      and c = ref h.(2)
      and d = ref h.(3)
      and e = ref h.(4)
      and f = ref h.(5)
      and g = ref h.(6)
      and hh = ref h.(7) in
      for i = 0 to 63 do
        let s1 = Int32.logxor (Int32.logxor (rotr !e 6) (rotr !e 11)) (rotr !e 25) in
        let ch = Int32.logxor (Int32.logand !e !f) (Int32.logand (Int32.lognot !e) !g) in
        let temp1 = Int32.add (Int32.add (Int32.add (Int32.add !hh s1) ch) k.(i)) w.(i) in
        let s0 = Int32.logxor (Int32.logxor (rotr !a 2) (rotr !a 13)) (rotr !a 22) in
        let maj = Int32.logxor (Int32.logxor (Int32.logand !a !b) (Int32.logand !a !c)) (Int32.logand !b !c) in
        let temp2 = Int32.add s0 maj in
        hh := !g;
        g := !f;
        f := !e;
        e := Int32.add !d temp1;
        d := !c;
        c := !b;
        b := !a;
        a := Int32.add temp1 temp2
      done;
      h.(0) <- Int32.add h.(0) !a;
      h.(1) <- Int32.add h.(1) !b;
      h.(2) <- Int32.add h.(2) !c;
      h.(3) <- Int32.add h.(3) !d;
      h.(4) <- Int32.add h.(4) !e;
      h.(5) <- Int32.add h.(5) !f;
      h.(6) <- Int32.add h.(6) !g;
      h.(7) <- Int32.add h.(7) !hh
    done;
    let out = Bytes.create 32 in
    for i = 0 to 7 do
      let v = h.(i) in
      Bytes.set out (i * 4) (Char.chr (Int32.to_int (Int32.logand (Int32.shift_right_logical v 24) 0xffl)));
      Bytes.set out ((i * 4) + 1) (Char.chr (Int32.to_int (Int32.logand (Int32.shift_right_logical v 16) 0xffl)));
      Bytes.set out ((i * 4) + 2) (Char.chr (Int32.to_int (Int32.logand (Int32.shift_right_logical v 8) 0xffl)));
      Bytes.set out ((i * 4) + 3) (Char.chr (Int32.to_int (Int32.logand v 0xffl)))
    done;
    Bytes.unsafe_to_string out

  let to_hex (raw : string) : string =
    let hex_chars = "0123456789abcdef" in
    let n = String.length raw in
    let out = Bytes.create (n * 2) in
    for i = 0 to n - 1 do
      let c = Char.code raw.[i] in
      Bytes.set out (i * 2) hex_chars.[c lsr 4];
      Bytes.set out ((i * 2) + 1) hex_chars.[c land 0x0f]
    done;
    Bytes.unsafe_to_string out

  let base64_encode (s : string) : string =
    let tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" in
    let len = String.length s in
    let buf = Buffer.create (((len + 2) / 3) * 4) in
    let rec loop i =
      if i >= len then ()
      else
        let b0 = Char.code s.[i] in
        let has1 = i + 1 < len in
        let has2 = i + 2 < len in
        let b1 = if has1 then Char.code s.[i + 1] else 0 in
        let b2 = if has2 then Char.code s.[i + 2] else 0 in
        let triple = (b0 lsl 16) lor (b1 lsl 8) lor b2 in
        Buffer.add_char buf tbl.[(triple lsr 18) land 0x3f];
        Buffer.add_char buf tbl.[(triple lsr 12) land 0x3f];
        Buffer.add_char buf (if has1 then tbl.[(triple lsr 6) land 0x3f] else '=');
        Buffer.add_char buf (if has2 then tbl.[triple land 0x3f] else '=');
        loop (i + 3)
    in
    loop 0;
    Buffer.contents buf

  let sha256_hex (msg : string) : string = to_hex (sha256_raw msg)

  let hmac_sha256_raw ~(key : string) (msg : string) : string =
    let key_bytes = if String.length key > 64 then sha256_raw key else key in
    let o_pad = Bytes.make 64 '\x5c' in
    let i_pad = Bytes.make 64 '\x36' in
    for i = 0 to String.length key_bytes - 1 do
      let b = Char.code key_bytes.[i] in
      Bytes.set o_pad i (Char.chr (b lxor 0x5c));
      Bytes.set i_pad i (Char.chr (b lxor 0x36))
    done;
    let inner = sha256_raw (Bytes.unsafe_to_string i_pad ^ msg) in
    sha256_raw (Bytes.unsafe_to_string o_pad ^ inner)

  let hmac_sha256_hex ~(key : string) (msg : string) : string =
    to_hex (hmac_sha256_raw ~key msg)

  let hmac_sha256_base64 ~(key : string) (msg : string) : string =
    base64_encode (hmac_sha256_raw ~key msg)

  let constant_time_equal (a : string) (b : string) : bool =
    let la = String.length a and lb = String.length b in
    if la <> lb then false
    else
      let diff = ref 0 in
      for i = 0 to la - 1 do
        diff := !diff lor (Char.code a.[i] lxor Char.code b.[i])
      done;
      !diff = 0
end

module Config = struct
  type t = {
    api_key : string;
    api_secret : string;
    base_url : string;
  }

  (* Sandbox pk_test_... and Production pk_live_... share https://api.paymos.io. *)
  let default_base_url = "https://api.paymos.io"

  let has_crlf_or_nul s =
    let found = ref false in
    for i = 0 to String.length s - 1 do
      let c = s.[i] in
      if c = '\r' || c = '\n' || c = '\000' then found := true
    done;
    !found

  let has_suffix s suffix =
    let slen = String.length s in
    let plen = String.length suffix in
    slen >= plen && String.sub s (slen - plen) plen = suffix

  let validate_port port_str =
    let len = String.length port_str in
    if len = 0 || len > 5 then
      invalid_arg "base_url port must be a number in range 1..65535";
    let port = ref 0 in
    for i = 0 to len - 1 do
      let c = port_str.[i] in
      if c < '0' || c > '9' then invalid_arg "base_url port must be numeric";
      port := (!port * 10) + (Char.code c - Char.code '0')
    done;
    if !port < 1 || !port > 65535 then
      invalid_arg "base_url port out of range 1..65535"

  let is_numeric_or_hex_label label =
    let len = String.length label in
    if len = 0 then false
    else if len > 2 && label.[0] = '0' && (label.[1] = 'x' || label.[1] = 'X') then (
      let ok = ref true in
      for i = 2 to len - 1 do
        let c = label.[i] in
        if not ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) then
          ok := false
      done;
      !ok)
    else (
      let ok = ref true in
      for i = 0 to len - 1 do
        let c = label.[i] in
        if c < '0' || c > '9' then ok := false
      done;
      !ok)

  let is_non_public_or_noncanonical_ipv4 host =
    let labels = String.split_on_char '.' host in
    if labels = [] then true
    else if not (List.for_all is_numeric_or_hex_label labels) then false
    else
      match labels with
      | [ p0; p1; p2; p3 ] ->
          let parse_octet part =
            let len = String.length part in
            if len = 0 || len > 3 || (len > 1 && part.[0] = '0') then None
            else
              let v = ref 0 in
              let ok = ref true in
              for i = 0 to len - 1 do
                let c = part.[i] in
                if c < '0' || c > '9' then ok := false
                else v := (!v * 10) + (Char.code c - Char.code '0')
              done;
              if !ok && !v <= 255 then Some !v else None
          in
          (match (parse_octet p0, parse_octet p1, parse_octet p2, parse_octet p3) with
          | Some b0, Some b1, Some _, Some _ ->
              b0 = 0
              || b0 = 10
              || (b0 = 100 && b1 land 0xC0 = 64)
              || b0 = 127
              || (b0 = 169 && b1 = 254)
              || (b0 = 172 && b1 >= 16 && b1 <= 31)
              || (b0 = 192 && b1 = 168)
              || (b0 = 198 && (b1 = 18 || b1 = 19))
              || b0 >= 224
          | _ -> true)
      | _ -> true

  let parse_ipv6_groups host =
    let len = String.length host in
    if len = 0 || String.contains host '.' || String.contains host '%' then None
    else
      let parse_part part =
        if part = "" then Some []
        else
          let segs = String.split_on_char ':' part in
          let rec loop acc = function
            | [] -> Some (List.rev acc)
            | seg :: rest ->
                let slen = String.length seg in
                if slen = 0 || slen > 4 then None
                else
                  let v = ref 0 in
                  let ok = ref true in
                  for i = 0 to slen - 1 do
                    let c = seg.[i] in
                    let d =
                      if c >= '0' && c <= '9' then Char.code c - Char.code '0'
                      else if c >= 'a' && c <= 'f' then 10 + Char.code c - Char.code 'a'
                      else if c >= 'A' && c <= 'F' then 10 + Char.code c - Char.code 'A'
                      else -1
                    in
                    if d < 0 then ok := false else v := (!v lsl 4) lor d
                  done;
                  if !ok then loop (!v :: acc) rest else None
          in
          loop [] segs
      in
      let find_double_colon from =
        let rec scan i =
          if i + 1 >= len then None
          else if host.[i] = ':' && host.[i + 1] = ':' then Some i
          else scan (i + 1)
        in
        scan from
      in
      match find_double_colon 0 with
      | None -> (
          match parse_part host with
          | Some gs when List.length gs = 8 -> Some (Array.of_list gs)
          | _ -> None)
      | Some idx -> (
          if find_double_colon (idx + 2) <> None then None
          else
            match
              (parse_part (String.sub host 0 idx), parse_part (String.sub host (idx + 2) (len - idx - 2)))
            with
            | Some left, Some right when List.length left + List.length right < 8 ->
                let arr = Array.make 8 0 in
                List.iteri (fun i v -> arr.(i) <- v) left;
                let offset = 8 - List.length right in
                List.iteri (fun i v -> arr.(offset + i) <- v) right;
                Some arr
            | _ -> None)

  let is_non_public_ipv6_groups g =
    let first4_zero = g.(0) = 0 && g.(1) = 0 && g.(2) = 0 && g.(3) = 0 in
    (first4_zero && g.(4) = 0 && (g.(5) = 0 || g.(5) = 0xFFFF))
    || (first4_zero && g.(4) = 0xFFFF && g.(5) = 0)
    || (g.(0) = 0x0064 && g.(1) = 0xFF9B)
    || g.(0) land 0xFFC0 = 0xFE80
    || g.(0) land 0xFFC0 = 0xFEC0
    || g.(0) land 0xFE00 = 0xFC00
    || g.(0) land 0xFF00 = 0xFF00
    || (g.(0) = 0x2001 && g.(1) = 0x0DB8)
    || (g.(0) = 0x0100 && g.(1) = 0 && g.(2) = 0 && g.(3) = 0)

  let validate_base_url raw =
    if has_crlf_or_nul raw then invalid_arg "base_url must not contain CR, LF, or NUL";
    let s = String.trim raw in
    if s = "" then default_base_url
    else (
      let len = String.length s in
      for i = 0 to len - 1 do
        let code = Char.code s.[i] in
        if code <= 0x20 || code = 0x7f || s.[i] = '?' || s.[i] = '#' || s.[i] = '@' || s.[i] = '\\' then
          invalid_arg "base_url must not contain whitespace, control characters, userinfo, query, fragment, or backslashes"
      done;
      let rec strip_trailing_slashes n =
        if n > 0 && s.[n - 1] = '/' then strip_trailing_slashes (n - 1) else n
      in
      let clean = String.sub s 0 (strip_trailing_slashes len) in
      let lower = String.lowercase_ascii clean in
      if String.length lower <= 8 || String.sub lower 0 8 <> "https://" then
        invalid_arg "base_url must use https:// scheme";
      let rest = String.sub clean 8 (String.length clean - 8) in
      let authority =
        match String.index_opt rest '/' with
        | Some idx -> String.sub rest 0 idx
        | None -> rest
      in
      let auth_len = String.length authority in
      if auth_len = 0 || authority.[0] = ':' then
        invalid_arg "base_url must include a non-empty host";
      if authority.[0] = '[' then (
        match String.index_opt authority ']' with
        | None -> invalid_arg "base_url contains malformed IPv6 host"
        | Some close_idx ->
            if close_idx <= 1 then invalid_arg "base_url contains empty IPv6 host";
            let ipv6_host = String.sub authority 1 (close_idx - 1) in
            if close_idx + 1 < auth_len then (
              if authority.[close_idx + 1] <> ':' then
                invalid_arg "base_url contains malformed IPv6 authority";
              validate_port (String.sub authority (close_idx + 2) (auth_len - close_idx - 2)));
            (match parse_ipv6_groups ipv6_host with
            | Some g when not (is_non_public_ipv6_groups g) -> ()
            | _ ->
                invalid_arg
                  "base_url must not target malformed, loopback, link-local, unique-local, multicast, or reserved IPv6 addresses"))
      else (
        let raw_host =
          match String.rindex_opt authority ':' with
          | Some colon ->
              if String.index_opt authority ':' <> Some colon then
                invalid_arg "base_url contains malformed host/port";
              validate_port (String.sub authority (colon + 1) (auth_len - colon - 1));
              String.sub authority 0 colon
          | None -> authority
        in
        let lower_host = String.lowercase_ascii raw_host in
        let rec strip_dots n =
          if n > 0 && lower_host.[n - 1] = '.' then strip_dots (n - 1) else n
        in
        let host = String.sub lower_host 0 (strip_dots (String.length lower_host)) in
        if host = "" then invalid_arg "base_url must include a non-empty host";
        if
          host = "localhost"
          || host = "metadata"
          || host = "metadata.google.internal"
          || has_suffix host ".localhost"
          || has_suffix host ".local"
          || has_suffix host ".localdomain"
          || has_suffix host ".internal"
        then invalid_arg "base_url must not target localhost or internal host names";
        if is_non_public_or_noncanonical_ipv4 host then
          invalid_arg
            "base_url must not target loopback, private, link-local, non-canonical, or reserved IPv4 addresses");
      clean)

  let validate_invoice_id id =
    if has_crlf_or_nul id then invalid_arg "invoice_id must not contain CR, LF, or NUL";
    let trimmed = String.trim id in
    let len = String.length trimmed in
    if len = 0 || len > 128 || trimmed = "." || trimmed = ".." then
      invalid_arg "invalid invoice_id";
    for i = 0 to len - 1 do
      let c = trimmed.[i] in
      let ok =
        (c >= 'a' && c <= 'z')
        || (c >= 'A' && c <= 'Z')
        || (c >= '0' && c <= '9')
        || c = '_' || c = '-'
      in
      if not ok then invalid_arg "invalid invoice_id"
    done;
    trimmed

  let make ?base_url ~api_key ~api_secret () =
    if has_crlf_or_nul api_key || has_crlf_or_nul api_secret then
      invalid_arg "api_key and api_secret must not contain CR, LF, or NUL";
    let url =
      match base_url with
      | Some u -> validate_base_url u
      | None -> default_base_url
    in
    {
      api_key = String.trim api_key;
      api_secret = String.trim api_secret;
      base_url = url;
    }

  let build_string_to_sign ~timestamp ~method_ ~path ?(query = "") ?(body = "") () =
    let body_hash = if body = "" then "" else Crypto.sha256_hex body in
    Printf.sprintf "%s\n%s\n%s\n%s\n%s"
      timestamp (String.uppercase_ascii method_) path query body_hash

  let authorization_header cfg ~timestamp ~method_ ~path ?(query = "") ?(body = "") () =
    let msg = build_string_to_sign ~timestamp ~method_ ~path ~query ~body () in
    let sig_b64 = Crypto.hmac_sha256_base64 ~key:cfg.api_secret msg in
    Printf.sprintf "HMAC-SHA256 %s:%s" cfg.api_key sig_b64

  let signed_headers cfg ~timestamp ~method_ ~path ?(query = "") ?(body = "") () =
    let base =
      [
        ("Authorization", authorization_header cfg ~timestamp ~method_ ~path ~query ~body ());
        ("X-Request-Timestamp", timestamp);
        ("Accept", "application/json");
        ("User-Agent", "paymos-ocaml/1.0.2");
      ]
    in
    if body <> "" then base @ [ ("Content-Type", "application/json") ] else base

  let time_url cfg = cfg.base_url ^ "/v1/time"
  let invoices_url cfg = cfg.base_url ^ "/v1/invoices"
  let invoice_url cfg id = cfg.base_url ^ "/v1/invoices/" ^ validate_invoice_id id
  let payment_channels_url cfg = cfg.base_url ^ "/v1/payment-channels"
  let refunds_url cfg = cfg.base_url ^ "/v1/refunds"
  let withdrawals_url cfg = cfg.base_url ^ "/v1/withdrawals"
  let balances_url cfg = cfg.base_url ^ "/v1/balances"
end

module Webhook = struct
  let default_tolerance_seconds = 300

  let is_hex64 s =
    if String.length s <> 64 then false
    else
      let ok = ref true in
      for i = 0 to 63 do
        match s.[i] with
        | '0' .. '9' | 'a' .. 'f' | 'A' .. 'F' -> ()
        | _ -> ok := false
      done;
      !ok

  let parse_strict_timestamp s =
    let len = String.length s in
    if len = 0 || len > 12 then None
    else if len > 1 && s.[0] = '0' then None
    else
      let rec loop i acc =
        if i = len then Some acc
        else
          match s.[i] with
          | '0' .. '9' as c ->
              let d = Int64.of_int (Char.code c - Char.code '0') in
              loop (i + 1) (Int64.add (Int64.mul acc 10L) d)
          | _ -> None
      in
      loop 0 0L

  let within_tolerance ~current ~ts ~tolerance_seconds =
    if tolerance_seconds <= 0 then false
    else
      let high, low = if current >= ts then (current, ts) else (ts, current) in
      let diff = Int64.sub high low in
      diff >= 0L && diff <= Int64.of_int tolerance_seconds

  let parse_header header =
    let parts = String.split_on_char ',' header in
    let ts = ref None in
    let sigs = ref [] in
    let sig_count = ref 0 in
    let invalid = ref false in
    List.iter
      (fun part ->
        if not !invalid then
          match String.index_opt part '=' with
          | None -> ()
          | Some idx ->
              let k = String.trim (String.sub part 0 idx) in
              let v = String.trim (String.sub part (idx + 1) (String.length part - idx - 1)) in
              if k = "t" then (
                if Option.is_some !ts then invalid := true
                else
                  match parse_strict_timestamp v with
                  | Some t -> ts := Some t
                  | None -> invalid := true)
              else if k = "v1" && is_hex64 v then (
                incr sig_count;
                if !sig_count > 16 then invalid := true
                else sigs := String.lowercase_ascii v :: !sigs))
      parts;
    if !invalid then (None, []) else (!ts, List.rev !sigs)

  let sign ~timestamp ~raw_body ~secret =
    let digest = Crypto.hmac_sha256_hex ~key:secret (Int64.to_string timestamp ^ "." ^ raw_body) in
    Printf.sprintf "t=%Ld,v1=%s" timestamp digest

  let verify
      ?(tolerance_seconds = default_tolerance_seconds)
      ?now
      ~raw_body
      ~signature_header
      ~secret
      () =
    let secret = String.trim secret in
    let header = String.trim signature_header in
    if tolerance_seconds <= 0 || secret = "" || header = "" then false
    else
      match parse_header header with
      | None, _ | _, [] -> false
      | Some ts, candidates ->
          let current =
            match now with
            | Some n -> n
            | None -> Int64.of_float (Unix.time ())
          in
          if not (within_tolerance ~current ~ts ~tolerance_seconds) then false
          else
            let expected = Crypto.hmac_sha256_hex ~key:secret (Int64.to_string ts ^ "." ^ raw_body) in
            List.exists (fun cand -> Crypto.constant_time_equal expected cand) candidates
end

module Invoice = struct
  type create_request = {
    project_id : string;
    amount : string;
    currency : string;
    external_order_id : string;
    network : string option;
    client_id : string option;
  }

  let escape_json_string s =
    let buf = Buffer.create (String.length s + 8) in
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
        | c when Char.code c < 0x20 -> Buffer.add_string buf (Printf.sprintf "\\u%04x" (Char.code c))
        | c -> Buffer.add_char buf c)
      s;
    Buffer.add_char buf '"';
    Buffer.contents buf

  let make_create_request
      ?(currency = "USD")
      ?network
      ?client_id
      ~project_id
      ~amount
      ~external_order_id
      () =
    {
      project_id = String.trim project_id;
      amount = String.trim amount;
      currency = String.uppercase_ascii (String.trim currency);
      external_order_id = String.trim external_order_id;
      network = Option.map (fun n -> String.uppercase_ascii (String.trim n)) network;
      client_id = Option.map String.trim client_id;
    }

  let to_json req =
    let fields =
      [
        ("project_id", Some req.project_id);
        ("amount", Some req.amount);
        ("currency", Some req.currency);
        ("external_order_id", Some req.external_order_id);
        ("network", req.network);
        ("client_id", req.client_id);
      ]
    in
    let pairs =
      List.filter_map
        (fun (k, v) ->
          match v with
          | Some s when String.trim s <> "" -> Some (escape_json_string k ^ ":" ^ escape_json_string (String.trim s))
          | _ -> None)
        fields
    in
    "{" ^ String.concat "," pairs ^ "}"
end
