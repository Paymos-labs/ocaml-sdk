(* Pure OCaml RFC 2104 HMAC-SHA256 and constant-time equality. *)

let sha256_bytes ~key ~message =
  let key_bytes =
    if String.length key > 64 then Sha256.digest_bytes key else key
  in
  let key_len = String.length key_bytes in
  let i_pad = Bytes.make 64 '\x36' in
  let o_pad = Bytes.make 64 '\x5c' in
  for i = 0 to key_len - 1 do
    let b = Char.code key_bytes.[i] in
    Bytes.set i_pad i (Char.chr (b lxor 0x36));
    Bytes.set o_pad i (Char.chr (b lxor 0x5c))
  done;
  let inner_ctx = Sha256.init () in
  Sha256.update inner_ctx (Bytes.to_string i_pad);
  Sha256.update inner_ctx message;
  let inner_digest = Sha256.finalize inner_ctx in
  let outer_ctx = Sha256.init () in
  Sha256.update outer_ctx (Bytes.to_string o_pad);
  Sha256.update outer_ctx inner_digest;
  let result = Sha256.finalize outer_ctx in
  Bytes.fill i_pad 0 64 '\x00';
  Bytes.fill o_pad 0 64 '\x00';
  result

let sha256_hex ~key ~message = Sha256.to_hex (sha256_bytes ~key ~message)

let sha256_base64 ~key ~message =
  Sha256.base64_encode (sha256_bytes ~key ~message)

(* Branchless constant-time byte-string equality with zero early-exit branches. *)
let equal_constant_time a b =
  let la = String.length a in
  let lb = String.length b in
  let max_len = if la >= lb then la else lb in
  let diff = ref (la lxor lb) in
  for i = 0 to max_len - 1 do
    let ca = if i < la then Char.code (String.unsafe_get a i) else 0 in
    let cb = if i < lb then Char.code (String.unsafe_get b i) else 0 in
    diff := !diff lor (ca lxor cb)
  done;
  !diff = 0
