(* Zero-dependency conformance and hostile-security test suite for paymos. *)

let passed = ref 0
let failed = ref 0

let assert_true name cond =
  if cond then incr passed
  else (
    incr failed;
    Printf.eprintf "FAIL: %s\n" name)

let assert_eq_str name expected actual =
  if String.equal expected actual then incr passed
  else (
    incr failed;
    Printf.eprintf "FAIL: %s\n  expected: %S\n  actual:   %S\n" name expected
      actual)

let assert_eq_int name expected actual =
  if expected = actual then incr passed
  else (
    incr failed;
    Printf.eprintf "FAIL: %s\n  expected: %d\n  actual:   %d\n" name expected
      actual)

let assert_eq_int64 name expected actual =
  if Int64.equal expected actual then incr passed
  else (
    incr failed;
    Printf.eprintf "FAIL: %s\n  expected: %Ld\n  actual:   %Ld\n" name expected
      actual)

let assert_ok name = function
  | Ok v ->
      incr passed;
      v
  | Error msg ->
      incr failed;
      Printf.eprintf "FAIL: %s (expected Ok, got Error %s)\n" name msg;
      failwith name

let assert_error name = function
  | Error _ -> incr passed
  | Ok _ ->
      incr failed;
      Printf.eprintf "FAIL: %s (expected Error, got Ok)\n" name

let read_file path =
  let ic = open_in_bin path in
  let len = in_channel_length ic in
  let buf = really_input_string ic len in
  close_in ic;
  buf

let hex_to_bytes_exn h =
  match Paymos.Sha256.of_hex h with
  | Ok b -> b
  | Error msg -> failwith ("bad hex fixture: " ^ msg)

(* ========================================================================= *)
(* 1. NIST FIPS 180-4 SHA-256 & Base64 / Hex codecs                          *)
(* ========================================================================= *)

let test_sha256_and_codecs () =
  (* NIST FIPS 180-4 / CAVP SHA-256 vectors *)
  assert_eq_str "sha256 empty"
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    (Paymos.Sha256.digest_hex "");
  assert_eq_str "sha256 abc"
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    (Paymos.Sha256.digest_hex "abc");
  assert_eq_str "sha256 448-bit"
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    (Paymos.Sha256.digest_hex
       "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
  assert_eq_str "sha256 896-bit"
    "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    (Paymos.Sha256.digest_hex
       "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu");
  (* 1,000,000 'a' characters via streaming update *)
  let ctx = Paymos.Sha256.init () in
  let chunk = String.make 1000 'a' in
  for _ = 1 to 1000 do
    Paymos.Sha256.update ctx chunk
  done;
  assert_eq_str "sha256 1M a's streaming"
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    (Paymos.Sha256.to_hex (Paymos.Sha256.finalize ctx));
  (* Padding boundary lengths 55, 56, 63, 64, 119, 120, 128 *)
  List.iter
    (fun n ->
      let msg = String.init n (fun i -> Char.chr (65 + (i mod 26))) in
      let one_shot = Paymos.Sha256.digest_hex msg in
      let st = Paymos.Sha256.init () in
      for i = 0 to n - 1 do
        Paymos.Sha256.update_sub st msg ~off:i ~len:1
      done;
      assert_eq_str
        (Printf.sprintf "sha256 byte-by-byte boundary len=%d" n)
        one_shot
        (Paymos.Sha256.to_hex (Paymos.Sha256.finalize st)))
    [ 0; 1; 54; 55; 56; 57; 63; 64; 65; 119; 120; 128 ];
  (* Base64 RFC 4648 vectors *)
  assert_eq_str "b64 empty" "" (Paymos.Sha256.base64_encode "");
  assert_eq_str "b64 f" "Zg==" (Paymos.Sha256.base64_encode "f");
  assert_eq_str "b64 fo" "Zm8=" (Paymos.Sha256.base64_encode "fo");
  assert_eq_str "b64 foo" "Zm9v" (Paymos.Sha256.base64_encode "foo");
  assert_eq_str "b64 foobar" "Zm9vYmFy" (Paymos.Sha256.base64_encode "foobar");
  assert_eq_str "b64 decode foobar" "foobar"
    (assert_ok "b64 decode" (Paymos.Sha256.base64_decode "Zm9vYmFy"));
  assert_error "b64 reject non-canonical padding bits"
    (Paymos.Sha256.base64_decode "Zh==");
  assert_error "b64 reject bad length" (Paymos.Sha256.base64_decode "Zm9");
  assert_error "hex lower rejects uppercase"
    (Paymos.Sha256.of_lower_hex "AA");
  assert_error "hex odd length rejected" (Paymos.Sha256.of_hex "abc")

(* ========================================================================= *)
(* 2. RFC 4231 HMAC-SHA256 test cases 1..7 + constant-time equality          *)
(* ========================================================================= *)

let test_hmac_rfc4231 () =
  (* Test Case 1 *)
  assert_eq_str "rfc4231 tc1"
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    (Paymos.Hmac.sha256_hex
       ~key:(String.make 20 '\x0b')
       ~message:"Hi There");
  (* Test Case 2 *)
  assert_eq_str "rfc4231 tc2"
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    (Paymos.Hmac.sha256_hex ~key:"Jefe" ~message:"what do ya want for nothing?");
  (* Test Case 3 *)
  assert_eq_str "rfc4231 tc3"
    "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    (Paymos.Hmac.sha256_hex
       ~key:(String.make 20 '\xaa')
       ~message:(String.make 50 '\xdd'));
  (* Test Case 4 *)
  assert_eq_str "rfc4231 tc4"
    "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
    (Paymos.Hmac.sha256_hex
       ~key:
         (hex_to_bytes_exn
            "0102030405060708090a0b0c0d0e0f10111213141516171819")
       ~message:(String.make 50 '\xcd'));
  (* Test Case 5 (full 32 bytes; RFC truncates to 128 bits = first 32 hex chars) *)
  let tc5 =
    Paymos.Hmac.sha256_hex
      ~key:(String.make 20 '\x0c')
      ~message:"Test With Truncation"
  in
  assert_eq_str "rfc4231 tc5 prefix" "a3b6167473100ee06e0c796c2955552b"
    (String.sub tc5 0 32);
  (* Test Case 6 (131-byte key > 64-byte SHA-256 block size) *)
  assert_eq_str "rfc4231 tc6 long key"
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    (Paymos.Hmac.sha256_hex
       ~key:(String.make 131 '\xaa')
       ~message:"Test Using Larger Than Block-Size Key - Hash Key First");
  (* Test Case 7 (131-byte key + 152-byte message) *)
  assert_eq_str "rfc4231 tc7 long key+msg"
    "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
    (Paymos.Hmac.sha256_hex
       ~key:(String.make 131 '\xaa')
       ~message:
         "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.");
  (* Constant-time equality *)
  assert_true "ct_eq empty" (Paymos.Hmac.equal_constant_time "" "");
  assert_true "ct_eq equal"
    (Paymos.Hmac.equal_constant_time "deadbeef" "deadbeef");
  assert_true "ct_eq diff first"
    (not (Paymos.Hmac.equal_constant_time "aeadbeef" "deadbeef"));
  assert_true "ct_eq diff last"
    (not (Paymos.Hmac.equal_constant_time "deadbeee" "deadbeef"));
  assert_true "ct_eq diff length"
    (not (Paymos.Hmac.equal_constant_time "deadbeef" "deadbee"))

(* ========================================================================= *)
(* 3. Pure OCaml RFC 8259 JSON parser & serializer                           *)
(* ========================================================================= *)

let test_json_codec () =
  let j =
    assert_ok "json parse unicode & surrogate pair"
      (Paymos.Json.parse
         "{\"bmp\":\"\\u00e9\",\"rocket\":\"\\uD83D\\uDE80\",\"int\":1700000000,\"neg\":-42,\"flt\":1.5,\"arr\":[true,false,null]}")
  in
  assert_eq_str "json bmp utf8" "\xc3\xa9"
    (Option.get (Option.bind (Paymos.Json.member "bmp" j) Paymos.Json.as_string));
  assert_eq_str "json surrogate pair rocket utf8" "\xf0\x9f\x9a\x80"
    (Option.get
       (Option.bind (Paymos.Json.member "rocket" j) Paymos.Json.as_string));
  assert_eq_int64 "json int64" 1700000000L
    (Option.get (Option.bind (Paymos.Json.member "int" j) Paymos.Json.as_int64));
  let encoded = assert_ok "json encode roundtrip" (Paymos.Json.encode j) in
  let reparsed = assert_ok "json reparse" (Paymos.Json.parse encoded) in
  assert_true "json structural equality" (Paymos.Json.equal j reparsed);
  (* Depth limit: 64 allowed, 65 rejected *)
  let depth64 = String.make 64 '[' ^ String.make 64 ']' in
  let depth65 = String.make 65 '[' ^ String.make 65 ']' in
  ignore (assert_ok "json depth 64 ok" (Paymos.Json.parse depth64));
  assert_error "json depth 65 rejected" (Paymos.Json.parse depth65);
  (* Size cap *)
  assert_error "json max_bytes enforced"
    (Paymos.Json.parse ~max_bytes:8 "{\"a\":\"123456\"}");
  (* Reject malformed / hostile inputs *)
  List.iter
    (fun (label, bad) ->
      assert_error ("json rejects " ^ label) (Paymos.Json.parse bad))
    [
      ("empty", "");
      ("trailing garbage", "{\"a\":1} trailing");
      ("trailing comma obj", "{\"a\":1,}");
      ("trailing comma arr", "[1,]");
      ("leading zero", "01");
      ("NaN literal", "NaN");
      ("Infinity literal", "Infinity");
      ("float overflow", "1e9999");
      ("unescaped control char", "\"hi\nworld\"");
      ("lone high surrogate", "\"\\uD83D\"");
      ("lone low surrogate", "\"\\uDE80\"");
      ("invalid utf8 byte", "\"\xff\"");
      ("overlong utf8", "\"\xc0\xaf\"");
      ("single quoted", "'abc'");
    ];
  (* Duplicate keys rejected when requested *)
  assert_error "json duplicate keys rejected"
    (Paymos.Json.parse ~reject_duplicate_keys:true "{\"a\":1,\"a\":2}");
  (* Serializer rejects NaN and Infinity *)
  assert_error "json encode rejects NaN"
    (Paymos.Json.encode (Paymos.Json.Float Float.nan));
  assert_error "json encode rejects Infinity"
    (Paymos.Json.encode (Paymos.Json.Float Float.infinity));
  assert_eq_str "json encode float 1.0" "1.0"
    (assert_ok "json encode float 1.0"
       (Paymos.Json.encode (Paymos.Json.Float 1.0)))

(* ========================================================================= *)
(* 4. Canonical Catalog (Paymos.Constants)                                   *)
(* ========================================================================= *)

let test_constants () =
  assert_eq_str "canonical api base" "https://api.paymos.io"
    Paymos.Constants.api_base_url;
  assert_eq_str "canonical checkout base" "https://checkout.paymos.io"
    Paymos.Constants.checkout_base_url;
  assert_eq_int "4 stablecoins" 4 (List.length Paymos.Constants.stablecoins);
  assert_eq_int "1 gold-backed asset" 1
    (List.length Paymos.Constants.gold_backed_assets);
  assert_eq_int "5 accepted crypto assets" 5
    (List.length Paymos.Constants.accepted_crypto_assets);
  assert_true "XAUT is classified as gold-backed only"
    (not (Paymos.Constants.is_stablecoin "XAUT"));
  assert_true "XAUT IS gold-backed"
    (Paymos.Constants.is_gold_backed_asset "XAUT");
  assert_eq_int "13 deposit networks" 13
    (List.length Paymos.Constants.deposit_networks);
  assert_eq_int "11 withdrawal networks" 11
    (List.length Paymos.Constants.withdrawal_networks);
  assert_true "NEAR is deposit-only"
    (Paymos.Constants.is_deposit_network "NEAR"
    && not (Paymos.Constants.is_withdrawal_network "NEAR"));
  assert_true "SUI is deposit-only"
    (Paymos.Constants.is_deposit_network "SUI"
    && not (Paymos.Constants.is_withdrawal_network "SUI"));
  assert_true "USDT on TRC20 supported"
    (Paymos.Constants.is_supported_deposit_pair ~currency:"USDT" ~network:"TRC20");
  assert_true "USDT on BASE unsupported"
    (not
       (Paymos.Constants.is_supported_deposit_pair ~currency:"USDT"
          ~network:"BASE"));
  assert_true "USDC on SUI deposit supported, withdrawal rejected"
    (Paymos.Constants.is_supported_deposit_pair ~currency:"USDC" ~network:"SUI"
    && not
         (Paymos.Constants.is_supported_withdrawal_pair ~currency:"USDC"
            ~network:"SUI"));
  assert_true "XAUT on ERC20 only"
    (Paymos.Constants.is_supported_deposit_pair ~currency:"XAUT" ~network:"ERC20"
    && not
         (Paymos.Constants.is_supported_deposit_pair ~currency:"XAUT"
            ~network:"TRC20"));
  (* 45 unique ISO 4217 fiat currencies *)
  assert_eq_int "45 fiat currencies" 45
    (List.length Paymos.Constants.fiat_currencies);
  let unique_fiat =
    List.sort_uniq String.compare Paymos.Constants.fiat_currency_codes
  in
  assert_eq_int "45 unique fiat codes" 45 (List.length unique_fiat);
  let zero_dec =
    List.filter (fun (_, d) -> d = 0) Paymos.Constants.fiat_currencies
  in
  let three_dec =
    List.filter (fun (_, d) -> d = 3) Paymos.Constants.fiat_currencies
  in
  let two_dec =
    List.filter (fun (_, d) -> d = 2) Paymos.Constants.fiat_currencies
  in
  assert_eq_int "4 zero-decimal fiat" 4 (List.length zero_dec);
  assert_eq_int "2 three-decimal fiat" 2 (List.length three_dec);
  assert_eq_int "39 two-decimal fiat" 39 (List.length two_dec);
  (* Exact precision validator *)
  ignore
    (assert_ok "JPY integer amount"
       (Paymos.Constants.validate_fiat_amount ~currency:"JPY" ~amount:"1500"));
  assert_error "JPY rejects fractional"
    (Paymos.Constants.validate_fiat_amount ~currency:"JPY" ~amount:"1500.5");
  ignore
    (assert_ok "KWD 3-decimal amount"
       (Paymos.Constants.validate_fiat_amount ~currency:"KWD" ~amount:"12.345"));
  assert_error "KWD rejects 4 decimals"
    (Paymos.Constants.validate_fiat_amount ~currency:"KWD" ~amount:"12.3456");
  ignore
    (assert_ok "BHD 3-decimal amount"
       (Paymos.Constants.validate_fiat_amount ~currency:"BHD" ~amount:"0.250"));
  ignore
    (assert_ok "USD 2-decimal amount"
       (Paymos.Constants.validate_fiat_amount ~currency:"USD" ~amount:"47.00"));
  assert_error "USD rejects 3 decimals"
    (Paymos.Constants.validate_fiat_amount ~currency:"USD" ~amount:"47.001");
  ignore
    (assert_ok "XAUT 6-decimal invoice amount"
       (Paymos.Constants.validate_invoice_amount ~currency:"XAUT"
          ~amount:"0.123456"));
  assert_error "XAUT rejects 7 decimals"
    (Paymos.Constants.validate_invoice_amount ~currency:"XAUT"
       ~amount:"0.1234567");
  assert_error "USDT rejects 3 decimals on invoice"
    (Paymos.Constants.validate_invoice_amount ~currency:"USDT" ~amount:"10.001");
  assert_error "amount zero rejected"
    (Paymos.Constants.validate_fiat_amount ~currency:"USD" ~amount:"0.00");
  assert_error "amount negative rejected"
    (Paymos.Constants.validate_fiat_amount ~currency:"USD" ~amount:"-10.00");
  assert_error "amount leading zero rejected"
    (Paymos.Constants.validate_fiat_amount ~currency:"USD" ~amount:"010.00");
  (* 18 canonical webhook event types *)
  assert_eq_int "18 webhook event types" 18
    (List.length Paymos.Constants.webhook_event_types);
  assert_eq_int "18 unique webhook event types" 18
    (List.length
       (List.sort_uniq String.compare Paymos.Constants.webhook_event_types));
  assert_true "invoice.paid is terminal"
    (Paymos.Constants.is_terminal_webhook_event_type "invoice.paid");
  assert_true "invoice.paid_late is non-terminal"
    (Paymos.Constants.is_known_webhook_event_type "invoice.paid_late"
    && not
         (Paymos.Constants.is_terminal_webhook_event_type "invoice.paid_late"));
  assert_true "withdrawal.completion_rewound is non-terminal"
    (Paymos.Constants.is_known_webhook_event_type "withdrawal.completion_rewound"
    && not
         (Paymos.Constants.is_terminal_webhook_event_type
            "withdrawal.completion_rewound"))

(* ========================================================================= *)
(* 5. ALL 20/20 contract.json Conformance Vectors                            *)
(* ========================================================================= *)

let req_str_at path json =
  match Option.bind (Paymos.Json.at_path path json) Paymos.Json.as_string with
  | Some s -> s
  | None -> failwith ("missing string at path: " ^ String.concat "." path)

let req_int64_at path json =
  match Option.bind (Paymos.Json.at_path path json) Paymos.Json.as_int64 with
  | Some n -> n
  | None -> failwith ("missing int64 at path: " ^ String.concat "." path)

let find_contract_path () =
  if Sys.file_exists "fixtures/contract.json" then "fixtures/contract.json"
  else if Sys.file_exists "test/fixtures/contract.json" then
    "test/fixtures/contract.json"
  else failwith "Cannot locate fixtures/contract.json"

let test_contract_vectors () =
  let raw = read_file (find_contract_path ()) in
  let contract = assert_ok "parse fixtures/contract.json" (Paymos.Json.parse raw) in
  assert_eq_str "contract base_url" Paymos.Constants.api_base_url
    (req_str_at [ "base_url" ] contract);
  (* Verify GET /v1/time in resources.system *)
  let sys_list =
    Option.get
      (Option.bind
         (Paymos.Json.at_path [ "resources"; "system" ] contract)
         Paymos.Json.as_list)
  in
  let time_op = List.hd sys_list in
  assert_eq_str "contract time path" "/v1/time" (req_str_at [ "path" ] time_op);

  (* Vector 1: post_signing *)
  let ps = Option.get (Paymos.Json.at_path [ "vectors"; "post_signing" ] contract) in
  let signed_post =
    assert_ok "vector post_signing"
      (Paymos.Signing.sign_request
         ~api_key:(req_str_at [ "api_key" ] ps)
         ~api_secret:(req_str_at [ "api_secret" ] ps)
         ~timestamp:(req_str_at [ "timestamp" ] ps)
         ~meth:(req_str_at [ "method" ] ps)
         ~path:(req_str_at [ "path" ] ps)
         ~query:(req_str_at [ "query" ] ps)
         ~body:(req_str_at [ "body" ] ps)
         ())
  in
  assert_eq_str "post_signing body_sha256"
    (req_str_at [ "body_sha256" ] ps)
    signed_post.body_hash;
  assert_eq_str "post_signing signature"
    "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    signed_post.signature;
  assert_eq_str "post_signing signature matches contract"
    (req_str_at [ "signature" ] ps)
    signed_post.signature;
  assert_eq_str "post_signing authorization"
    (req_str_at [ "authorization" ] ps)
    signed_post.authorization;

  (* Vector 2: post_empty_body_signing *)
  let pe =
    Option.get
      (Paymos.Json.at_path [ "vectors"; "post_empty_body_signing" ] contract)
  in
  let signed_empty =
    assert_ok "vector post_empty_body_signing"
      (Paymos.Signing.sign_request
         ~api_key:(req_str_at [ "api_key" ] pe)
         ~api_secret:(req_str_at [ "api_secret" ] pe)
         ~timestamp:(req_str_at [ "timestamp" ] pe)
         ~meth:(req_str_at [ "method" ] pe)
         ~path:(req_str_at [ "path" ] pe)
         ~query:(req_str_at [ "query" ] pe)
         ~body:(req_str_at [ "body" ] pe)
         ())
  in
  assert_eq_str "post_empty_body body_sha256 is empty" "" signed_empty.body_hash;
  assert_eq_str "post_empty_body signature"
    "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    signed_empty.signature;
  assert_eq_str "post_empty_body signature matches contract"
    (req_str_at [ "signature" ] pe)
    signed_empty.signature;
  assert_eq_str "post_empty_body authorization"
    (req_str_at [ "authorization" ] pe)
    signed_empty.authorization;

  (* Vector 3: get_query_signing (both pre-formatted query and unsorted query_params) *)
  let gq =
    Option.get (Paymos.Json.at_path [ "vectors"; "get_query_signing" ] contract)
  in
  let signed_get =
    assert_ok "vector get_query_signing raw query"
      (Paymos.Signing.sign_request
         ~api_key:(req_str_at [ "api_key" ] gq)
         ~api_secret:(req_str_at [ "api_secret" ] gq)
         ~timestamp:(req_str_at [ "timestamp" ] gq)
         ~meth:(req_str_at [ "method" ] gq)
         ~path:(req_str_at [ "path" ] gq)
         ~query:(req_str_at [ "query" ] gq)
         ~body:(req_str_at [ "body" ] gq)
         ())
  in
  assert_eq_str "get_query_signing signature"
    "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    signed_get.signature;
  assert_eq_str "get_query_signing signature matches contract"
    (req_str_at [ "signature" ] gq)
    signed_get.signature;
  let signed_get_from_pairs =
    assert_ok "vector get_query_signing unsorted pairs"
      (Paymos.Signing.sign_request
         ~api_key:(req_str_at [ "api_key" ] gq)
         ~api_secret:(req_str_at [ "api_secret" ] gq)
         ~timestamp:(req_str_at [ "timestamp" ] gq)
         ~meth:"get"
         ~path:(req_str_at [ "path" ] gq)
         ~query_params:
           [
             ("status", "paid_over");
             ("project_id", "prj/a");
             ("limit", "50");
             ("status", "paid");
           ]
         ())
  in
  assert_eq_str "get_query_signing unsorted pairs matches contract"
    (req_str_at [ "signature" ] gq)
    signed_get_from_pairs.signature;

  (* Vector 4: primary multi-v1 webhook vector *)
  let wh = Option.get (Paymos.Json.at_path [ "vectors"; "webhook" ] contract) in
  let wh_secret = req_str_at [ "secret" ] wh in
  let wh_now = req_int64_at [ "now" ] wh in
  let wh_tol = Int64.to_int (req_int64_at [ "tolerance_seconds" ] wh) in
  let wh_body = req_str_at [ "raw_body" ] wh in
  let wh_header = req_str_at [ "header" ] wh in
  let wh_expected_sig = req_str_at [ "signature" ] wh in
  assert_eq_str "webhook signature pinned"
    "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    wh_expected_sig;
  let wh_sig =
    assert_ok "webhook sign_payload"
      (Paymos.Webhook.sign_payload ~secret:wh_secret
         ~timestamp:(req_int64_at [ "timestamp" ] wh)
         ~raw_body:wh_body)
  in
  assert_eq_str "webhook computed digest" wh_expected_sig wh_sig;
  let wh_res =
    Paymos.Webhook.verify_detailed ~tolerance_seconds:wh_tol ~now:wh_now
      ~raw_body:wh_body ~signature_header:wh_header ~secret:wh_secret ()
  in
  assert_true "webhook multi-v1 valid" wh_res.valid;
  assert_eq_int "webhook matched second v1" 1 (Option.get wh_res.matched_index);
  assert_eq_int "webhook signature count" 2 wh_res.signature_count;
  (match
     Paymos.Webhook.verify_and_parse ~tolerance_seconds:wh_tol ~now:wh_now
       ~raw_body:wh_body ~signature_header:wh_header ~secret:wh_secret ()
   with
  | Ok ev ->
      assert_eq_str "webhook event_id" "evt_123" ev.event_id;
      assert_eq_str "webhook event_type" "invoice.paid" ev.event_type;
      assert_eq_int "webhook version" 1 ev.version;
      assert_eq_str "webhook resource id" "inv_123"
        (Option.get (Paymos.Webhook.event_resource_id ev))
  | Error err ->
      incr failed;
      Printf.eprintf "FAIL: webhook verify_and_parse: %s\n" err.message);

  (* Vectors 5..20: ALL 16 TON webhook vectors in contract.json *)
  let ton_section =
    Option.get (Paymos.Json.at_path [ "vectors"; "ton_webhooks" ] contract)
  in
  let ton_secret = req_str_at [ "secret" ] ton_section in
  let ton_now = req_int64_at [ "now" ] ton_section in
  let ton_vecs =
    Option.get
      (Option.bind (Paymos.Json.member "vectors" ton_section) Paymos.Json.as_list)
  in
  assert_eq_int "contract has 16 TON webhook vectors" 16 (List.length ton_vecs);
  List.iter
    (fun v ->
      let name = req_str_at [ "name" ] v in
      let expected_id = req_str_at [ "event_id" ] v in
      let expected_type = req_str_at [ "event_type" ] v in
      let expected_ver = Int64.to_int (req_int64_at [ "version" ] v) in
      let header = req_str_at [ "header" ] v in
      let raw_body = req_str_at [ "raw_body" ] v in
      match
        Paymos.Webhook.verify_and_parse ~now:ton_now ~raw_body
          ~signature_header:header ~secret:ton_secret ()
      with
      | Error err ->
          incr failed;
          Printf.eprintf "FAIL: ton_webhook %s: %s\n" name err.message
      | Ok ev ->
          assert_eq_str ("ton " ^ name ^ " event_id") expected_id ev.event_id;
          assert_eq_str ("ton " ^ name ^ " event_type") expected_type
            ev.event_type;
          assert_eq_int ("ton " ^ name ^ " version") expected_ver ev.version;
          let expects =
            Option.get
              (Option.bind (Paymos.Json.member "expect" v) Paymos.Json.as_list)
          in
          List.iter
            (fun exp ->
              let path =
                List.map
                  (fun j -> Option.get (Paymos.Json.as_string j))
                  (Option.get
                     (Option.bind (Paymos.Json.member "path" exp)
                        Paymos.Json.as_list))
              in
              let expected_val = Option.get (Paymos.Json.member "value" exp) in
              let actual_val = Paymos.Json.at_path path ev.data in
              assert_true
                (Printf.sprintf "ton %s expect %s" name (String.concat "." path))
                (match actual_val with
                | Some av -> Paymos.Json.equal expected_val av
                | None -> false))
            expects)
    ton_vecs;

  (* ProblemDetails contract fixtures (flat + multi) *)
  let pd_flat_json =
    Option.get (Paymos.Json.at_path [ "vectors"; "problem_details"; "flat" ] contract)
  in
  let pd_flat =
    Paymos.Problem.parse ~status:409 (Paymos.Json.to_string pd_flat_json)
  in
  assert_eq_int "problem flat status" 409 pd_flat.status;
  assert_eq_str "problem flat code" "conflict" (Option.get pd_flat.code);
  assert_eq_str "problem flat field" "client_request_id"
    (Option.get pd_flat.field);
  assert_true "problem flat kind" (pd_flat.kind = Paymos.Problem.Conflict);

  let pd_multi_json =
    Option.get (Paymos.Json.at_path [ "vectors"; "problem_details"; "multi" ] contract)
  in
  let pd_multi =
    Paymos.Problem.parse ~status:400 (Paymos.Json.to_string pd_multi_json)
  in
  assert_eq_int "problem multi status" 400 pd_multi.status;
  assert_eq_str "problem multi code" "validation_failed"
    (Option.get pd_multi.code);
  assert_eq_int "problem multi errors count" 1 (List.length pd_multi.errors);
  let fe = List.hd pd_multi.errors in
  assert_eq_str "problem multi error field" "address" (Option.get fe.field);
  assert_eq_str "problem multi error code" "field_required" (Option.get fe.code);

  (* Invoice product fixtures from contract.json *)
  let inv_multi =
    Option.get
      (Paymos.Json.at_path [ "vectors"; "invoices"; "create_multi_product" ]
         contract)
  in
  let resp_body =
    Paymos.Json.to_string (Option.get (Paymos.Json.member "response" inv_multi))
  in
  let captured_body = ref "" in
  let transport (req : Paymos.Client.request) =
    captured_body := Option.value req.body ~default:"";
    Ok { Paymos.Client.status = 201; headers = []; body = resp_body }
  in
  let client =
    match
      Paymos.Client.create ~api_key:"pk_test_key" ~api_secret:"sk_test_secret"
        ~clock:(fun () -> 1700000000L)
        ~sleep_ms:(fun _ -> ())
        ~transport ()
    with
    | Ok c -> c
    | Error err -> failwith (Paymos.Client.error_to_string err)
  in
  let create_req =
    Paymos.Client.make_create_invoice_request ~project_id:"prj_1" ~amount:"59.00"
      ~currency:"USD" ~external_order_id:"order-product-multi"
      ~products:
        [
          {
            Paymos.Client.title = "Studio Pro";
            description = Some "One-month access";
            quantity = 2;
            unit_amount = "24.50";
          };
          {
            Paymos.Client.title = "Priority Support";
            description = None;
            quantity = 1;
            unit_amount = "12.00";
          };
        ]
      ()
  in
  (match Paymos.Client.create_invoice client create_req with
  | Error err ->
      incr failed;
      Printf.eprintf "FAIL: invoice multi product: %s\n"
        (Paymos.Client.error_to_string err)
  | Ok inv ->
      assert_eq_str "invoice multi id" "inv_prod_2" inv.invoice_id;
      let pay_url = Option.get inv.payment_url in
      ignore
        (assert_ok "contract payment_url passes Checkout.validate_checkout_url"
           (Paymos.Checkout.validate_checkout_url pay_url));
      let sent = assert_ok "parse sent invoice body" (Paymos.Json.parse !captured_body) in
      let sent_prods =
        Option.get
          (Option.bind (Paymos.Json.member "products" sent) Paymos.Json.as_list)
      in
      assert_eq_int "sent products count" 2 (List.length sent_prods);
      let second = List.nth sent_prods 1 in
      assert_true "omits null optional description"
        (Paymos.Json.member "description" second = None));

  (* Refund wire contract: never sends rejected_fields *)
  let ref_captured = ref "" in
  let refund_resp =
    "{\"withdrawal_id\":\"wdr_ref_1\",\"invoice_id\":\"inv_74BPZFhr9qy9Uz2fbRkdJX\",\"mode\":\"full\",\"external_order_id\":\"refund-order-1\",\"status\":\"created\",\"is_final\":false,\"is_test\":true,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\",\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"created_at\":1700000000,\"type\":\"refund\",\"project_id\":\"prj_1\"}"
  in
  let ref_client =
    match
      Paymos.Client.create ~api_key:"pk_test_key" ~api_secret:"sk_test_secret"
        ~clock:(fun () -> 1700000000L)
        ~sleep_ms:(fun _ -> ())
        ~transport:(fun req ->
          ref_captured := Option.value req.body ~default:"";
          Ok { Paymos.Client.status = 201; headers = []; body = refund_resp })
        ()
    with
    | Ok c -> c
    | Error err -> failwith (Paymos.Client.error_to_string err)
  in
  match
    Paymos.Client.create_refund ref_client
      {
        invoice_id = "inv_74BPZFhr9qy9Uz2fbRkdJX";
        mode = Full;
        external_order_id = "refund-order-1";
      }
  with
  | Error err ->
      incr failed;
      Printf.eprintf "FAIL: create_refund: %s\n" (Paymos.Client.error_to_string err)
  | Ok ref_obj ->
      assert_eq_str "refund withdrawal_id" "wdr_ref_1" ref_obj.withdrawal_id;
      let sent = assert_ok "parse refund body" (Paymos.Json.parse !ref_captured) in
      List.iter
        (fun forbidden ->
          assert_true ("refund omits " ^ forbidden)
            (Paymos.Json.member forbidden sent = None))
        [ "amount"; "currency"; "network"; "destination_address"; "address"; "parts" ]

(* ========================================================================= *)
(* 6. Hostile Webhook Security & Rotation Tests                              *)
(* ========================================================================= *)

let test_webhook_security () =
  let raw_body =
    "{\"event_id\":\"evt_rot_1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_final\":true,\"is_test\":true}}"
  in
  let ts = 1700000000L in
  let sec_old = "whsec_old_secret" in
  let sec_new = "whsec_new_secret" in
  (* Rotation: signed by old secret, verified with primary=new, secondary=old *)
  let hdr_old =
    assert_ok "build header old"
      (Paymos.Webhook.build_signature_header ~secret:sec_old ~timestamp:ts
         ~raw_body ())
  in
  let r_rot =
    Paymos.Webhook.verify_detailed ~now:ts ~raw_body ~signature_header:hdr_old
      ~secret:sec_new ~secondary_secret:sec_old ()
  in
  assert_true "rotation matches secondary secret" r_rot.valid;
  assert_eq_int "rotation matched_secret_index=1" 1
    (Option.get r_rot.matched_secret_index);
  (* Dual-v1 header signed with both secrets *)
  let hdr_dual =
    assert_ok "build dual header"
      (Paymos.Webhook.build_signature_header ~secret:sec_new
         ~secondary_secret:sec_old ~timestamp:ts ~raw_body ())
  in
  assert_true "dual header verifies with old secret alone"
    (Paymos.Webhook.verify ~now:ts ~raw_body ~signature_header:hdr_dual
       ~secret:sec_old ());
  (* Replay tolerance boundary *)
  assert_true "skew 300s accepted"
    (Paymos.Webhook.verify ~tolerance_seconds:300 ~now:(Int64.add ts 300L)
       ~raw_body ~signature_header:hdr_old ~secret:sec_old ());
  let r_skew_past =
    Paymos.Webhook.verify_detailed ~tolerance_seconds:300
      ~now:(Int64.add ts 301L) ~raw_body ~signature_header:hdr_old
      ~secret:sec_old ()
  in
  assert_true "skew +301s rejected"
    ((not r_skew_past.valid)
    && r_skew_past.reason = Some Paymos.Webhook.Timestamp_skew);
  let r_skew_future =
    Paymos.Webhook.verify_detailed ~tolerance_seconds:300
      ~now:(Int64.sub ts 301L) ~raw_body ~signature_header:hdr_old
      ~secret:sec_old ()
  in
  assert_true "skew -301s rejected"
    ((not r_skew_future.valid)
    && r_skew_future.reason = Some Paymos.Webhook.Timestamp_skew);
  (* Fail-closed header parsing *)
  let good_hex =
    assert_ok "sign hex"
      (Paymos.Webhook.sign_payload ~secret:sec_old ~timestamp:ts ~raw_body)
  in
  let bad_headers =
    [
      ("duplicate t=", Printf.sprintf "t=%Ld,t=%Ld,v1=%s" ts ts good_hex);
      ("leading zero t=", "t=01700000000,v1=" ^ good_hex);
      ("zero t=", "t=0,v1=" ^ good_hex);
      ("uppercase hex", Printf.sprintf "t=%Ld,v1=%s" ts (String.uppercase_ascii good_hex));
      ("short hex", Printf.sprintf "t=%Ld,v1=%s" ts (String.sub good_hex 0 63));
      ("empty segment", Printf.sprintf "t=%Ld,,v1=%s" ts good_hex);
      ("missing v1", Printf.sprintf "t=%Ld" ts);
      ("missing t", "v1=" ^ good_hex);
      ("crlf injection", Printf.sprintf "t=%Ld,v1=%s\r\nX-Inject: 1" ts good_hex);
      ( "17 signatures DoS",
        Printf.sprintf "t=%Ld,%s" ts
          (String.concat "," (List.init 17 (fun _ -> "v1=" ^ good_hex))) );
    ]
  in
  List.iter
    (fun (label, bad_hdr) ->
      let res =
        Paymos.Webhook.verify_detailed ~now:ts ~raw_body
          ~signature_header:bad_hdr ~secret:sec_old ()
      in
      assert_true ("webhook rejects " ^ label)
        ((not res.valid) && res.reason = Some Paymos.Webhook.Malformed_header))
    bad_headers;
  (* Tampered body fails *)
  let r_tamper =
    Paymos.Webhook.verify_detailed ~now:ts ~raw_body:(raw_body ^ " ")
      ~signature_header:hdr_old ~secret:sec_old ()
  in
  assert_true "tampered body rejected"
    ((not r_tamper.valid)
    && r_tamper.reason = Some Paymos.Webhook.Signature_mismatch);
  (* Header extraction: canonical only, fail closed on duplicate *)
  assert_true "extract canonical case-insensitive"
    (Paymos.Webhook.extract_signature_header
       [ ("x-webhook-signature", hdr_old) ]
    = Ok hdr_old);
  assert_true "extract rejects duplicate header"
    (Paymos.Webhook.extract_signature_header
       [ ("X-Webhook-Signature", hdr_old); ("x-webhook-signature", hdr_old) ]
    = Error Paymos.Webhook.Malformed_header);
  assert_true "extract rejects missing header"
    (Paymos.Webhook.extract_signature_header [ ("X-Other-Sig", hdr_old) ]
    = Error Paymos.Webhook.Missing_signature);
  (* Valid signature over duplicate-key JSON fails Invalid_payload *)
  let dup_body =
    "{\"event_id\":\"e1\",\"event_id\":\"e2\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}"
  in
  let dup_hdr =
    assert_ok "sign dup body"
      (Paymos.Webhook.build_signature_header ~secret:sec_old ~timestamp:ts
         ~raw_body:dup_body ())
  in
  match
    Paymos.Webhook.verify_and_parse ~now:ts ~raw_body:dup_body
      ~signature_header:dup_hdr ~secret:sec_old ()
  with
  | Error res ->
      assert_true "duplicate JSON keys in webhook rejected"
        (res.reason = Some Paymos.Webhook.Invalid_payload)
  | Ok _ ->
      incr failed;
      Printf.eprintf "FAIL: expected duplicate JSON keys in webhook to fail\n"

(* ========================================================================= *)
(* 7. Hosted Checkout URL & Secret Redaction Tests                           *)
(* ========================================================================= *)

let test_checkout_and_redaction () =
  assert_eq_str "build checkout url"
    "https://checkout.paymos.io/invoice/inv_abc_123"
    (assert_ok "build checkout url"
       (Paymos.Checkout.build_checkout_url "inv_abc_123"));
  assert_eq_str "build checkout embed url"
    "https://checkout.paymos.io/invoice/inv_abc_123?embed=true"
    (assert_ok "build checkout embed url"
       (Paymos.Checkout.build_checkout_url ~embed:true "inv_abc_123"));
  assert_error "checkout build rejects traversal"
    (Paymos.Checkout.build_checkout_url "../evil");
  ignore
    (assert_ok "validate checkout.paymos.io"
       (Paymos.Checkout.validate_checkout_url
          "https://checkout.paymos.io/invoice/inv_123?embed=true"));
  ignore
    (assert_ok "validate pay.paymos.io"
       (Paymos.Checkout.validate_checkout_url "https://pay.paymos.io/i/inv_1"));
  List.iter
    (fun (label, bad_url) ->
      assert_error ("checkout rejects " ^ label)
        (Paymos.Checkout.validate_checkout_url bad_url))
    [
      ("http scheme", "http://checkout.paymos.io/invoice/inv_1");
      ("bare root host", "https://" ^ "paymos.io" ^ "/invoice/inv_1");
      ("evil host", "https://evil.example/invoice/inv_1");
      ("suffix spoofing", "https://checkout.paymos.io.evil.example/invoice/1");
      ("hyphen spoofing", "https://evil-paymos.io/invoice/1");
      ("userinfo @", "https://user@checkout.paymos.io/invoice/1");
      ("explicit port", "https://checkout.paymos.io:443/invoice/1");
      ("fragment", "https://checkout.paymos.io/invoice/1#top");
      ("traversal", "https://checkout.paymos.io/invoice/../other");
      ("encoded CRLF", "https://checkout.paymos.io/invoice/inv_1%0d%0a");
      ("raw secret in query", "https://checkout.paymos.io/invoice/1?k=sk_live_abc");
      ( "encoded secret in query",
        "https://checkout.paymos.io/invoice/1?k=sk%5Flive%5Fabc" );
      ( "double-encoded secret in query",
        "https://checkout.paymos.io/invoice/1?k=sk%255Flive%255Fabc" );
    ];
  (* Secret redactor *)
  let leaky =
    "task_id=42 Authorization: HMAC-SHA256 pk_test_abc:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak= secret=sk_live_999 whsec_secret123 rk_live_pay1 t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
  in
  let safe = Paymos.Problem.redact_secrets leaky in
  assert_true "redactor preserves non-secret word task_id"
    (String.length safe > 0 && String.sub safe 0 10 = "task_id=42");
  List.iter
    (fun secret_frag ->
      let found =
        let nlen = String.length secret_frag in
        let slen = String.length safe in
        let rec scan i =
          if i > slen - nlen then false
          else if String.sub safe i nlen = secret_frag then true
          else scan (i + 1)
        in
        scan 0
      in
      assert_true ("redactor masked " ^ secret_frag) (not found))
    [
      "pk_test_abc";
      "AS+pbf8GlSGee9Oh";
      "999";
      "secret123";
      "pay1";
      "ffffffffffffffffffff";
      "8f62822925c2d12af1b8";
    ]

(* ========================================================================= *)
(* 8. Client Security Guards, Key Scopes, Retries, Pagination & All Routes   *)
(* ========================================================================= *)

let make_client ~api_key ~transport ?(max_retries = 2) ?(max_response_bytes = 4 * 1024 * 1024)
    ?(sleep_ms = fun _ -> ()) ?(clock = fun () -> 1700000000L) () =
  match
    Paymos.Client.create ~api_key ~api_secret:"sk_test_secret" ~max_retries
      ~base_delay_ms:10 ~max_response_bytes ~clock ~sleep_ms ~transport ()
  with
  | Ok c -> c
  | Error err -> failwith (Paymos.Client.error_to_string err)

let test_client_guards_and_operations () =
  let dummy_transport _ =
    Ok { Paymos.Client.status = 200; headers = []; body = "{}" }
  in
  (* Anti-SSRF base_url validation *)
  assert_eq_str "normalize base_url strips :443 and slash"
    "https://api.paymos.io"
    (assert_ok "normalize base_url"
       (Paymos.Client.normalize_base_url "HTTPS://API.PAYMOS.IO:443/"));
  List.iter
    (fun (label, bad_url) ->
      assert_error ("base_url rejects " ^ label)
        (Paymos.Client.normalize_base_url bad_url))
    [
      ("http", "http://api.paymos.io");
      ("ipv4 loopback", "https://127.0.0.1");
      ("ipv4 decimal", "https://2130706433");
      ("ipv6 loopback", "https://[::1]");
      ("localhost", "https://localhost");
      ("cloud metadata", "https://metadata.google.internal");
      ("internal suffix", "https://api.service.internal");
      ("non-root path", "https://api.paymos.io/v1");
      ("userinfo", "https://user:pass@api.paymos.io");
      ("query", "https://api.paymos.io?a=1");
      ("fragment", "https://api.paymos.io#x");
    ];

  (* Unauthenticated GET /v1/time sends NO Authorization or X-Request-Timestamp *)
  let time_req_seen = ref None in
  let time_client =
    make_client ~api_key:"pk_test_key"
      ~transport:(fun req ->
        time_req_seen := Some req;
        Ok
          {
            Paymos.Client.status = 200;
            headers = [];
            body = "{\"server_time\":1783857600}";
          })
      ()
  in
  let st =
    match Paymos.Client.get_time time_client with
    | Ok v -> v
    | Error err -> failwith (Paymos.Client.error_to_string err)
  in
  assert_eq_int64 "get_time value" 1783857600L st.server_time;
  let treq = Option.get !time_req_seen in
  assert_eq_str "get_time url" "https://api.paymos.io/v1/time" treq.url;
  assert_true "get_time has NO Authorization header"
    (not (List.mem_assoc "Authorization" treq.headers));
  assert_true "get_time has NO X-Request-Timestamp header"
    (not (List.mem_assoc "X-Request-Timestamp" treq.headers));

  (* Redirect 3xx rejection *)
  let redir_calls = ref 0 in
  let redir_client =
    make_client ~api_key:"pk_test_key"
      ~transport:(fun _ ->
        incr redir_calls;
        Ok
          {
            Paymos.Client.status = 302;
            headers = [ ("Location", "https://evil.example/steal") ];
            body = "";
          })
      ()
  in
  (match Paymos.Client.get_invoice redir_client "inv_1" with
  | Error (Paymos.Client.Redirect_rejected { status = 302; _ }) ->
      incr passed;
      assert_eq_int "redirect never retried" 1 !redir_calls
  | _ ->
      incr failed;
      Printf.eprintf "FAIL: expected Redirect_rejected on HTTP 302\n");

  (* Oversized response rejection *)
  let big_client =
    make_client ~api_key:"pk_test_key" ~max_response_bytes:32
      ~transport:(fun _ ->
        Ok
          {
            Paymos.Client.status = 200;
            headers = [];
            body = String.make 64 'a';
          })
      ()
  in
  (match Paymos.Client.get_invoice big_client "inv_1" with
  | Error (Paymos.Client.Response_too_large { limit = 32; actual = 64 }) ->
      incr passed
  | _ ->
      incr failed;
      Printf.eprintf "FAIL: expected Response_too_large\n");

  (* Local key-scope guards (0 network calls on blocked operations!) *)
  let network_calls = ref 0 in
  let counting_transport req =
    incr network_calls;
    dummy_transport req
  in
  let live_payment = make_client ~api_key:"pk_live_abc" ~transport:counting_transport () in
  let sandbox_payment = make_client ~api_key:"pk_test_abc" ~transport:counting_transport () in
  let live_payout = make_client ~api_key:"rk_live_abc" ~transport:counting_transport () in
  let sandbox_payout = make_client ~api_key:"rk_test_abc" ~transport:counting_transport () in

  (* simulate_sandbox_payment blocked locally for Live Payment & Payout keys *)
  List.iter
    (fun (label, c) ->
      match
        Paymos.Client.simulate_sandbox_payment c ~invoice_id:"inv_1" ~stage:Paid
      with
      | Error (Paymos.Client.Configuration_error _) -> incr passed
      | _ ->
          incr failed;
          Printf.eprintf "FAIL: simulate_sandbox_payment should be blocked for %s\n"
            label)
    [
      ("pk_live_*", live_payment);
      ("rk_live_*", live_payout);
      ("rk_test_*", sandbox_payout);
    ];
  (* get_balances & create_withdrawal blocked locally for Payment keys *)
  List.iter
    (fun (label, c) ->
      (match Paymos.Client.get_balances c with
      | Error (Paymos.Client.Configuration_error _) -> incr passed
      | _ ->
          incr failed;
          Printf.eprintf "FAIL: get_balances should be blocked for %s\n" label);
      match
        Paymos.Client.create_withdrawal c
          {
            amount = "10.00";
            currency = "USDT";
            network = "TRC20";
            destination_address = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL";
            external_order_id = "wdr-1";
          }
      with
      | Error (Paymos.Client.Configuration_error _) -> incr passed
      | _ ->
          incr failed;
          Printf.eprintf "FAIL: create_withdrawal should be blocked for %s\n"
            label)
    [ ("pk_live_*", live_payment); ("pk_test_*", sandbox_payment) ];
  (* Deposit-only networks NEAR & SUI rejected locally for withdrawals *)
  List.iter
    (fun net ->
      match
        Paymos.Client.create_withdrawal sandbox_payout
          {
            amount = "10.00";
            currency = "USDC";
            network = net;
            destination_address = "0x1234";
            external_order_id = "wdr-dep-only";
          }
      with
      | Error (Paymos.Client.Validation_error _) -> incr passed
      | _ ->
          incr failed;
          Printf.eprintf "FAIL: withdrawal to deposit-only %s should fail\n" net)
    [ "NEAR"; "SUI" ];
  (* Zero network calls occurred during all blocked local checks! *)
  assert_eq_int "blocked local checks made 0 transport calls" 0 !network_calls;

  (* Payout key succeeds on get_balances & create_withdrawal *)
  let payout_ok =
    make_client ~api_key:"rk_test_payout"
      ~transport:(fun req ->
        if req.url = "https://api.paymos.io/v1/balances" then
          Ok
            {
              Paymos.Client.status = 200;
              headers = [];
              body = "[{\"currency\":\"USDT\",\"available\":\"250.00\"}]";
            }
        else if req.url = "https://api.paymos.io/v1/withdrawals" then
          Ok
            {
              Paymos.Client.status = 201;
              headers = [];
              body =
                "{\"withdrawal_id\":\"wdr_9\",\"status\":\"created\",\"is_final\":false,\"is_test\":true,\"amount\":\"25.00\",\"currency\":\"USDT\",\"network\":\"TRC20\",\"destination_address\":\"TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL\",\"external_order_id\":\"wdr-order-9\"}";
            }
        else Error (Paymos.Client.Transport_error ("unexpected url: " ^ req.url)))
      ()
  in
  (match Paymos.Client.get_balances payout_ok with
  | Ok [ b ] ->
      assert_eq_str "balance currency" "USDT" b.currency;
      assert_eq_str "balance available" "250.00" b.available
  | _ ->
      incr failed;
      Printf.eprintf "FAIL: get_balances with rk_test_* failed\n");
  (match
     Paymos.Client.create_withdrawal payout_ok
       {
         amount = "25.00";
         currency = "USDT";
         network = "TRC20";
         destination_address = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL";
         external_order_id = "wdr-order-9";
       }
   with
  | Ok w ->
      assert_eq_str "withdrawal id" "wdr_9" w.withdrawal_id;
      assert_eq_str "withdrawal network" "TRC20" w.network
  | Error err ->
      incr failed;
      Printf.eprintf "FAIL: create_withdrawal: %s\n"
        (Paymos.Client.error_to_string err));

  (* Payment channels CRUD + simulate_sandbox_payment with pk_test_* *)
  let ch_json =
    "{\"id\":\"pc_1\",\"project_id\":\"prj_1\",\"external_id\":\"cust-42\",\"status\":\"active\",\"is_fully_provisioned\":true,\"is_test\":true,\"networks\":[{\"network\":\"TRC20\",\"status\":\"active\",\"address\":\"TAddr1\",\"tokens\":[{\"symbol\":\"USDT\",\"minimum_deposit\":\"1.00\"}]}],\"created_at\":1700000000}"
  in
  let inv_json =
    "{\"invoice_id\":\"inv_sim_1\",\"project_id\":\"prj_1\",\"status\":\"paid\",\"is_final\":true,\"is_test\":true,\"payment_url\":\"https://checkout.paymos.io/invoice/inv_sim_1\"}"
  in
  let pc_client =
    make_client ~api_key:"pk_test_key"
      ~transport:(fun req ->
        if req.meth = "POST" && req.url = "https://api.paymos.io/v1/payment-channels"
        then Ok { Paymos.Client.status = 201; headers = []; body = ch_json }
        else if req.meth = "GET" && req.url = "https://api.paymos.io/v1/payment-channels/pc_1"
        then Ok { Paymos.Client.status = 200; headers = []; body = ch_json }
        else if req.meth = "GET" && req.url = "https://api.paymos.io/v1/payment-channels?limit=10"
        then
          Ok
            {
              Paymos.Client.status = 200;
              headers = [];
              body = "{\"items\":[" ^ ch_json ^ "],\"next_cursor\":null}";
            }
        else if
          req.meth = "POST"
          && req.url = "https://api.paymos.io/v1/sandbox/invoices/inv_sim_1/simulate-payment"
        then Ok { Paymos.Client.status = 200; headers = []; body = inv_json }
        else if
          req.meth = "POST"
          && req.url = "https://api.paymos.io/v1/invoices/inv_sim_1/cancel"
        then Ok { Paymos.Client.status = 200; headers = []; body = inv_json }
        else Error (Paymos.Client.Transport_error ("unexpected: " ^ req.url)))
      ()
  in
  (match Paymos.Client.create_payment_channel pc_client ~project_id:"prj_1" ~external_id:"cust-42" with
  | Ok ch -> assert_eq_str "payment channel id" "pc_1" ch.id
  | Error err -> failwith (Paymos.Client.error_to_string err));
  (match Paymos.Client.get_payment_channel pc_client "pc_1" with
  | Ok ch -> assert_eq_int "channel networks count" 1 (List.length ch.networks)
  | Error err -> failwith (Paymos.Client.error_to_string err));
  (match
     Paymos.Client.list_payment_channels pc_client
       ~params:{ Paymos.Client.default_payment_channel_list_params with limit = Some 10 }
       ()
   with
  | Ok page -> assert_eq_int "channel list count" 1 (List.length page.items)
  | Error err -> failwith (Paymos.Client.error_to_string err));
  (match
     Paymos.Client.simulate_sandbox_payment pc_client ~invoice_id:"inv_sim_1"
       ~stage:Paid
   with
  | Ok inv -> assert_eq_str "sandbox simulate status" "paid" inv.status
  | Error err -> failwith (Paymos.Client.error_to_string err));
  (match
     Paymos.Client.cancel_invoice pc_client ~invoice_id:"inv_sim_1"
       ~reason:"Customer cancelled order"
   with
  | Ok inv -> assert_eq_str "cancel invoice id" "inv_sim_1" inv.invoice_id
  | Error err -> failwith (Paymos.Client.error_to_string err));

  (* Retry policy: POST retries 429 with fresh timestamp, does NOT retry 500 *)
  let tick = ref 1700000000L in
  let seen_timestamps = ref [] in
  let sleeps = ref [] in
  let attempt = ref 0 in
  let retry_client =
    make_client ~api_key:"pk_test_key"
      ~clock:(fun () ->
        let t = !tick in
        tick := Int64.add t 1L;
        t)
      ~sleep_ms:(fun ms -> sleeps := ms :: !sleeps)
      ~transport:(fun req ->
        incr attempt;
        seen_timestamps :=
          (List.assoc "X-Request-Timestamp" req.headers) :: !seen_timestamps;
        if !attempt = 1 then
          Ok
            {
              Paymos.Client.status = 429;
              headers = [ ("Retry-After", "1") ];
              body = "{\"status\":429,\"code\":\"rate_limited\"}";
            }
        else Ok { Paymos.Client.status = 200; headers = []; body = inv_json })
      ()
  in
  (match
     Paymos.Client.cancel_invoice retry_client ~invoice_id:"inv_sim_1"
       ~reason:"retry test"
   with
  | Ok _ ->
      assert_eq_int "POST 429 retried once" 2 !attempt;
      assert_eq_int "Retry-After respected (1000ms)" 1000 (List.hd !sleeps);
      assert_true "retry re-signed with fresh timestamp"
        (List.nth !seen_timestamps 0 <> List.nth !seen_timestamps 1)
  | Error err ->
      incr failed;
      Printf.eprintf "FAIL: POST 429 retry failed: %s\n"
        (Paymos.Client.error_to_string err));

  let post_500_calls = ref 0 in
  let no_retry_500 =
    make_client ~api_key:"pk_test_key"
      ~transport:(fun _ ->
        incr post_500_calls;
        Ok
          {
            Paymos.Client.status = 500;
            headers = [];
            body = "{\"status\":500,\"title\":\"Internal Error\"}";
          })
      ()
  in
  (match
     Paymos.Client.cancel_invoice no_retry_500 ~invoice_id:"inv_1"
       ~reason:"no retry"
   with
  | Error (Paymos.Client.Api_error { status = 500; _ }) ->
      assert_eq_int "POST 500 never retried" 1 !post_500_calls
  | _ ->
      incr failed;
      Printf.eprintf "FAIL: expected Api_error 500\n");

  (* Cursor pagination + repeated cursor rejection *)
  let pages = function
    | None ->
        Ok { Paymos.Client.items = [ 1; 2 ]; next_cursor = Some "c2"; raw = Paymos.Json.Null }
    | Some "c2" ->
        Ok { Paymos.Client.items = [ 3 ]; next_cursor = None; raw = Paymos.Json.Null }
    | Some _ -> Error (Paymos.Client.Validation_error "unexpected cursor")
  in
  (match Paymos.Client.paginate pages with
  | Ok [ 1; 2; 3 ] -> incr passed
  | _ ->
      incr failed;
      Printf.eprintf "FAIL: paginate 2 pages\n");
  let loop_pages _ =
    Ok { Paymos.Client.items = [ 1 ]; next_cursor = Some "same"; raw = Paymos.Json.Null }
  in
  match Paymos.Client.paginate loop_pages with
  | Error (Paymos.Client.Validation_error _) -> incr passed
  | _ ->
      incr failed;
      Printf.eprintf "FAIL: paginate should reject repeated cursor\n"

let () =
  test_sha256_and_codecs ();
  test_hmac_rfc4231 ();
  test_json_codec ();
  test_constants ();
  test_contract_vectors ();
  test_webhook_security ();
  test_checkout_and_redaction ();
  test_client_guards_and_operations ();
  Printf.printf "paymos OCaml SDK tests: %d passed, %d failed\n" !passed !failed;
  if !failed > 0 then exit 1
