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

  let make ?base_url ~api_key ~api_secret () =
    let url =
      match base_url with
      | Some u when String.trim u <> "" ->
          let s = String.trim u in
          if String.length s > 0 && s.[String.length s - 1] = '/' then
            String.sub s 0 (String.length s - 1)
          else s
      | _ -> default_base_url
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
  let invoice_url cfg id = cfg.base_url ^ "/v1/invoices/" ^ id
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

  let parse_header header =
    let parts = String.split_on_char ',' header in
    let ts = ref None in
    let sigs = ref [] in
    List.iter
      (fun part ->
        match String.index_opt part '=' with
        | None -> ()
        | Some idx ->
            let k = String.trim (String.sub part 0 idx) in
            let v = String.trim (String.sub part (idx + 1) (String.length part - idx - 1)) in
            if k = "t" then (
              match Int64.of_string_opt v with
              | Some t when t >= 0L -> ts := Some t
              | _ -> ())
            else if k = "v1" && is_hex64 v then
              sigs := String.lowercase_ascii v :: !sigs)
      parts;
    (!ts, List.rev !sigs)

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
    if secret = "" || header = "" then false
    else
      match parse_header header with
      | None, _ | _, [] -> false
      | Some ts, candidates ->
          let current =
            match now with
            | Some n -> n
            | None -> Int64.of_float (Unix.time ())
          in
          let age = Int64.abs (Int64.sub current ts) in
          if tolerance_seconds > 0 && age > Int64.of_int tolerance_seconds then false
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
