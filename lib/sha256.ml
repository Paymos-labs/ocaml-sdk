(* Pure OCaml FIPS 180-4 SHA-256, strict hex, and RFC 4648 Base64 codecs.
   All mutable state is allocated per-call for OCaml 5 multicore domain safety. *)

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

type ctx = {
  state : int32 array;
  block : bytes;
  w : int32 array;
  mutable block_len : int;
  mutable total_bytes : int64;
  mutable finalized : bool;
}

let rotr x n =
  Int32.logor (Int32.shift_right_logical x n) (Int32.shift_left x (32 - n))

let init () =
  {
    state =
      [|
        0x6a09e667l;
        0xbb67ae85l;
        0x3c6ef372l;
        0xa54ff53al;
        0x510e527fl;
        0x9b05688cl;
        0x1f83d9abl;
        0x5be0cd19l;
      |];
    block = Bytes.create 64;
    w = Array.make 64 0l;
    block_len = 0;
    total_bytes = 0L;
    finalized = false;
  }

let compress_block ctx buf off =
  let w = ctx.w in
  for i = 0 to 15 do
    let p = off + (i * 4) in
    let b0 = Int32.of_int (Char.code (Bytes.get buf p)) in
    let b1 = Int32.of_int (Char.code (Bytes.get buf (p + 1))) in
    let b2 = Int32.of_int (Char.code (Bytes.get buf (p + 2))) in
    let b3 = Int32.of_int (Char.code (Bytes.get buf (p + 3))) in
    w.(i) <-
      Int32.logor
        (Int32.logor (Int32.shift_left b0 24) (Int32.shift_left b1 16))
        (Int32.logor (Int32.shift_left b2 8) b3)
  done;
  for i = 16 to 63 do
    let w15 = w.(i - 15) in
    let s0 =
      Int32.logxor
        (Int32.logxor (rotr w15 7) (rotr w15 18))
        (Int32.shift_right_logical w15 3)
    in
    let w2 = w.(i - 2) in
    let s1 =
      Int32.logxor
        (Int32.logxor (rotr w2 17) (rotr w2 19))
        (Int32.shift_right_logical w2 10)
    in
    w.(i) <- Int32.add (Int32.add (Int32.add w.(i - 16) s0) w.(i - 7)) s1
  done;
  let h = ctx.state in
  let a = ref h.(0)
  and b = ref h.(1)
  and c = ref h.(2)
  and d = ref h.(3)
  and e = ref h.(4)
  and f = ref h.(5)
  and g = ref h.(6)
  and hh = ref h.(7) in
  for i = 0 to 63 do
    let s1 =
      Int32.logxor (Int32.logxor (rotr !e 6) (rotr !e 11)) (rotr !e 25)
    in
    let ch =
      Int32.logxor (Int32.logand !e !f) (Int32.logand (Int32.lognot !e) !g)
    in
    let temp1 =
      Int32.add (Int32.add (Int32.add (Int32.add !hh s1) ch) k.(i)) w.(i)
    in
    let s0 =
      Int32.logxor (Int32.logxor (rotr !a 2) (rotr !a 13)) (rotr !a 22)
    in
    let maj =
      Int32.logxor
        (Int32.logxor (Int32.logand !a !b) (Int32.logand !a !c))
        (Int32.logand !b !c)
    in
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

let update_sub ctx data ~off ~len =
  if ctx.finalized then
    invalid_arg "Paymos.Sha256.update: context already finalized";
  if off < 0 || len < 0 || off > String.length data - len then
    invalid_arg "Paymos.Sha256.update_sub: invalid slice bounds";
  ctx.total_bytes <- Int64.add ctx.total_bytes (Int64.of_int len);
  let pos = ref off in
  let rem = ref len in
  if ctx.block_len > 0 && ctx.block_len + !rem >= 64 then (
    let take = 64 - ctx.block_len in
    Bytes.blit_string data !pos ctx.block ctx.block_len take;
    compress_block ctx ctx.block 0;
    ctx.block_len <- 0;
    pos := !pos + take;
    rem := !rem - take);
  while !rem >= 64 do
    Bytes.blit_string data !pos ctx.block 0 64;
    compress_block ctx ctx.block 0;
    pos := !pos + 64;
    rem := !rem - 64
  done;
  if !rem > 0 then (
    Bytes.blit_string data !pos ctx.block ctx.block_len !rem;
    ctx.block_len <- ctx.block_len + !rem)

let update ctx data = update_sub ctx data ~off:0 ~len:(String.length data)

let finalize ctx =
  if ctx.finalized then
    invalid_arg "Paymos.Sha256.finalize: context already finalized";
  ctx.finalized <- true;
  let bit_len = Int64.shift_left ctx.total_bytes 3 in
  Bytes.set ctx.block ctx.block_len '\x80';
  ctx.block_len <- ctx.block_len + 1;
  if ctx.block_len > 56 then (
    Bytes.fill ctx.block ctx.block_len (64 - ctx.block_len) '\x00';
    compress_block ctx ctx.block 0;
    ctx.block_len <- 0);
  Bytes.fill ctx.block ctx.block_len (56 - ctx.block_len) '\x00';
  for i = 0 to 7 do
    let shift = (7 - i) * 8 in
    let byte_val =
      Int64.to_int (Int64.logand (Int64.shift_right_logical bit_len shift) 0xffL)
    in
    Bytes.set ctx.block (56 + i) (Char.chr byte_val)
  done;
  compress_block ctx ctx.block 0;
  let out = Bytes.create 32 in
  for i = 0 to 7 do
    let v = ctx.state.(i) in
    Bytes.set out (i * 4)
      (Char.chr (Int32.to_int (Int32.logand (Int32.shift_right_logical v 24) 0xffl)));
    Bytes.set out ((i * 4) + 1)
      (Char.chr (Int32.to_int (Int32.logand (Int32.shift_right_logical v 16) 0xffl)));
    Bytes.set out ((i * 4) + 2)
      (Char.chr (Int32.to_int (Int32.logand (Int32.shift_right_logical v 8) 0xffl)));
    Bytes.set out ((i * 4) + 3)
      (Char.chr (Int32.to_int (Int32.logand v 0xffl)))
  done;
  (* Wipe temporary working buffers as defense-in-depth. *)
  Bytes.fill ctx.block 0 64 '\x00';
  Array.fill ctx.w 0 64 0l;
  Bytes.unsafe_to_string out

let to_hex raw =
  let hex_chars = "0123456789abcdef" in
  let n = String.length raw in
  let out = Bytes.create (n * 2) in
  for i = 0 to n - 1 do
    let c = Char.code raw.[i] in
    Bytes.set out (i * 2) hex_chars.[c lsr 4];
    Bytes.set out ((i * 2) + 1) hex_chars.[c land 0x0f]
  done;
  Bytes.unsafe_to_string out

let hex_nibble ~strict_lower c =
  match c with
  | '0' .. '9' -> Some (Char.code c - Char.code '0')
  | 'a' .. 'f' -> Some (10 + Char.code c - Char.code 'a')
  | 'A' .. 'F' when not strict_lower -> Some (10 + Char.code c - Char.code 'A')
  | _ -> None

let decode_hex_impl ~strict_lower s =
  let len = String.length s in
  if len mod 2 <> 0 then Error "hex input must have an even length"
  else
    let out = Bytes.create (len / 2) in
    let rec loop i =
      if i >= len then Ok (Bytes.unsafe_to_string out)
      else
        match
          ( hex_nibble ~strict_lower s.[i],
            hex_nibble ~strict_lower s.[i + 1] )
        with
        | Some hi, Some lo ->
            Bytes.set out (i / 2) (Char.chr ((hi lsl 4) lor lo));
            loop (i + 2)
        | _ -> Error "hex input contains invalid characters"
    in
    loop 0

let of_hex s = decode_hex_impl ~strict_lower:false s
let of_lower_hex s = decode_hex_impl ~strict_lower:true s

let digest_bytes msg =
  let ctx = init () in
  update ctx msg;
  finalize ctx

let digest_hex msg = to_hex (digest_bytes msg)

let base64_encode s =
  let tbl =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  in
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

let b64_val c =
  match c with
  | 'A' .. 'Z' -> Some (Char.code c - Char.code 'A')
  | 'a' .. 'z' -> Some (26 + Char.code c - Char.code 'a')
  | '0' .. '9' -> Some (52 + Char.code c - Char.code '0')
  | '+' -> Some 62
  | '/' -> Some 63
  | _ -> None

let base64_decode s =
  let len = String.length s in
  if len = 0 then Ok ""
  else if len mod 4 <> 0 then Error "base64 input length must be a multiple of 4"
  else
    let buf = Buffer.create ((len / 4) * 3) in
    let rec loop i =
      if i >= len then Ok (Buffer.contents buf)
      else
        let c0 = s.[i]
        and c1 = s.[i + 1]
        and c2 = s.[i + 2]
        and c3 = s.[i + 3] in
        let is_last = i + 4 = len in
        match (b64_val c0, b64_val c1) with
        | Some v0, Some v1 -> (
            if c2 = '=' && c3 = '=' then
              if not is_last then Error "unexpected base64 padding before end"
              else if v1 land 0x0f <> 0 then
                Error "non-canonical trailing base64 padding bits"
              else (
                Buffer.add_char buf (Char.chr ((v0 lsl 2) lor (v1 lsr 4)));
                Ok (Buffer.contents buf))
            else if c3 = '=' then
              if not is_last then Error "unexpected base64 padding before end"
              else
                match b64_val c2 with
                | Some v2 ->
                    if v2 land 0x03 <> 0 then
                      Error "non-canonical trailing base64 padding bits"
                    else (
                      Buffer.add_char buf (Char.chr ((v0 lsl 2) lor (v1 lsr 4)));
                      Buffer.add_char buf
                        (Char.chr (((v1 land 0x0f) lsl 4) lor (v2 lsr 2)));
                      Ok (Buffer.contents buf))
                | None -> Error "invalid base64 character"
            else
              match (b64_val c2, b64_val c3) with
              | Some v2, Some v3 ->
                  Buffer.add_char buf (Char.chr ((v0 lsl 2) lor (v1 lsr 4)));
                  Buffer.add_char buf
                    (Char.chr (((v1 land 0x0f) lsl 4) lor (v2 lsr 2)));
                  Buffer.add_char buf
                    (Char.chr (((v2 land 0x03) lsl 6) lor v3));
                  loop (i + 4)
              | _ -> Error "invalid base64 character")
        | _ -> Error "invalid base64 character"
    in
    loop 0
