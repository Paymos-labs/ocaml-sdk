let assert_eq name expected actual =
  if expected <> actual then (
    Printf.eprintf "FAIL %s: expected=%s actual=%s\n" name expected actual;
    exit 1)
  else Printf.printf "PASS %s\n" name

let assert_true name cond =
  if not cond then (
    Printf.eprintf "FAIL %s\n" name;
    exit 1)
  else Printf.printf "PASS %s\n" name

let () =
  (* 1. RFC 6234 SHA-256 test vectors *)
  assert_eq "sha256_empty"
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    (Paymos.Crypto.sha256_hex "");
  assert_eq "sha256_abc"
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    (Paymos.Crypto.sha256_hex "abc");

  (* 2. RFC 4231 HMAC-SHA256 test vector #2 ("Jefe" / "what do ya want for nothing?") *)
  assert_eq "hmac_sha256_rfc4231"
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    (Paymos.Crypto.hmac_sha256_hex ~key:"Jefe" "what do ya want for nothing?");

  (* 3. Paymos Config & URLs *)
  let prod = Paymos.Config.make ~environment:Production ~api_key:"pm_live_123" () in
  let sb = Paymos.Config.make ~environment:Sandbox ~api_key:"pm_test_123" () in
  assert_eq "prod_invoices_url" "https://api.paymos.io/api/v1/invoices" (Paymos.Config.invoices_url prod);
  assert_eq "sandbox_invoices_url" "https://sandbox-api.paymos.io/api/v1/invoices" (Paymos.Config.invoices_url sb);
  assert_true "auth_header_has_api_key"
    (List.assoc "X-Api-Key" (Paymos.Config.auth_headers prod) = "pm_live_123");

  (* 4. Webhook signing & verification (valid, dual-v1 rotation, tampered, expired, malformed) *)
  let secret = "whsec_ocaml_test_01" in
  let body = "{\"eventId\":\"evt_1\",\"eventType\":\"invoice.paid\"}" in
  let ts = 1796590000L in
  let sig_hdr = Paymos.Webhook.sign ~timestamp:ts ~raw_body:body ~secret in
  assert_true "webhook_valid"
    (Paymos.Webhook.verify ~raw_body:body ~signature_header:sig_hdr ~secret ~now:(Int64.add ts 15L) ());
  let old_sig = Paymos.Crypto.hmac_sha256_hex ~key:"whsec_rotated_old" (Int64.to_string ts ^ "." ^ body) in
  let dual_hdr = Printf.sprintf "t=%Ld,v1=%s,v1=%s" ts old_sig
      (Paymos.Crypto.hmac_sha256_hex ~key:secret (Int64.to_string ts ^ "." ^ body)) in
  assert_true "webhook_dual_v1"
    (Paymos.Webhook.verify ~raw_body:body ~signature_header:dual_hdr ~secret ~now:(Int64.add ts 15L) ());
  assert_true "webhook_rejects_tampered"
    (not (Paymos.Webhook.verify ~raw_body:(body ^ " ") ~signature_header:sig_hdr ~secret ~now:ts ()));
  assert_true "webhook_rejects_expired"
    (not (Paymos.Webhook.verify ~raw_body:body ~signature_header:sig_hdr ~secret ~now:(Int64.add ts 400L) ()));
  assert_true "webhook_rejects_malformed"
    (not (Paymos.Webhook.verify ~raw_body:body ~signature_header:"bad" ~secret ~now:ts ()));

  (* 5. Invoice JSON encoding *)
  let req =
    Paymos.Invoice.make_create_request
      ~amount:"29.99"
      ~currency:"usd"
      ~external_order_id:"ORD-42"
      ~description:"Pro \"Plan\""
      ~success_url:"https://merchant.example/ok"
      ()
  in
  let json = Paymos.Invoice.to_json req in
  assert_eq "invoice_json"
    "{\"amount\":\"29.99\",\"currency\":\"USD\",\"externalOrderId\":\"ORD-42\",\"description\":\"Pro \\\"Plan\\\"\",\"successUrl\":\"https://merchant.example/ok\"}"
    json;

  Printf.printf "ALL OCAML TESTS PASSED\n"
