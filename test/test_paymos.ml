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

  (* 2. RFC 4231 HMAC-SHA256 test vector #2 *)
  assert_eq "hmac_sha256_rfc4231"
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    (Paymos.Crypto.hmac_sha256_hex ~key:"Jefe" "what do ya want for nothing?");

  (* 3. Canonical Paymos SDK conformance vectors (plugins/sdk-conformance/contract.json) *)
  let cfg = Paymos.Config.make ~api_key:"pk_test_key" ~api_secret:"sk_test_secret" () in
  assert_eq "canonical_post_signing"
    "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    (Paymos.Config.authorization_header cfg ~timestamp:"1700000000" ~method_:"POST"
       ~path:"/v1/invoices" ~body:"{\"amount\":\"10.00\"}" ());
  assert_eq "canonical_post_empty_body_signing"
    "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    (Paymos.Config.authorization_header cfg ~timestamp:"1700000000" ~method_:"POST"
       ~path:"/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel" ());
  assert_eq "canonical_get_query_signing"
    "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    (Paymos.Config.authorization_header cfg ~timestamp:"1700000000" ~method_:"GET"
       ~path:"/v1/invoices" ~query:"?limit=50&project_id=prj%2Fa&status=paid&status=paid_over" ());

  (* 4. Canonical URLs & headers *)
  assert_eq "invoices_url" "https://api.paymos.io/v1/invoices" (Paymos.Config.invoices_url cfg);
  assert_eq "withdrawals_url" "https://api.paymos.io/v1/withdrawals" (Paymos.Config.withdrawals_url cfg);
  assert_eq "balances_url" "https://api.paymos.io/v1/balances" (Paymos.Config.balances_url cfg);
  let hdrs =
    Paymos.Config.signed_headers cfg ~timestamp:"1700000000" ~method_:"POST"
      ~path:"/v1/invoices" ~body:"{\"amount\":\"10.00\"}" ()
  in
  assert_eq "signed_auth_header"
    "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    (List.assoc "Authorization" hdrs);
  assert_eq "timestamp_header" "1700000000" (List.assoc "X-Request-Timestamp" hdrs);

  (* 5. Canonical dual-v1 webhook vector *)
  let secret = "whsec_test_secret" in
  let body =
    "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}"
  in
  let dual_hdr =
    "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
  in
  assert_true "webhook_canonical_dual_v1"
    (Paymos.Webhook.verify ~raw_body:body ~signature_header:dual_hdr ~secret ~now:1700000000L ());
  assert_true "webhook_rejects_tampered"
    (not (Paymos.Webhook.verify ~raw_body:(body ^ " ") ~signature_header:dual_hdr ~secret ~now:1700000000L ()));
  assert_true "webhook_rejects_expired"
    (not (Paymos.Webhook.verify ~raw_body:body ~signature_header:dual_hdr ~secret ~now:1700000400L ()));
  assert_true "webhook_rejects_malformed"
    (not (Paymos.Webhook.verify ~raw_body:body ~signature_header:"bad" ~secret ~now:1700000000L ()));

  (* 6. Canonical invoice JSON encoding *)
  let req =
    Paymos.Invoice.make_create_request
      ~project_id:"prj_1"
      ~amount:"29.99"
      ~currency:"usd"
      ~external_order_id:"ORD-42"
      ~network:"trc20"
      ~client_id:"cust-\"42\""
      ()
  in
  let json = Paymos.Invoice.to_json req in
  assert_eq "invoice_json"
    "{\"project_id\":\"prj_1\",\"amount\":\"29.99\",\"currency\":\"USD\",\"external_order_id\":\"ORD-42\",\"network\":\"TRC20\",\"client_id\":\"cust-\\\"42\\\"\"}"
    json;

  Printf.printf "ALL OCAML TESTS PASSED\n"
