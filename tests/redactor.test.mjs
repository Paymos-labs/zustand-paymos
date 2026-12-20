import assert from "node:assert/strict";
import test from "node:test";

import {
  maskKey,
  PaymosRedactor,
  REDACTED,
  redactSecrets,
  sanitizeForDisplay,
} from "../dist/esm/index.js";

test("O(N) redactor scrubs credentials, auth headers, webhook signatures, URL userinfo, and ANSI/VT500 bypasses", () => {
  assert.equal(maskKey("pk_test_abc123456"), "pk_test_****");
  assert.equal(maskKey(["whsec", "demo123"].join("_")), "whsec_****");
  assert.equal(PaymosRedactor.REDACTED, REDACTED);

  // URL userinfo scrubbing with zero false positives on emails
  assert.equal(
    redactSecrets("Connect https://alice:s3cr3tp4ss@api.paymos.io/v1/invoices now"),
    "Connect https://[REDACTED]@api.paymos.io/v1/invoices now",
  );
  assert.equal(
    redactSecrets("Contact support@paymos.io or alex@paymos.io"),
    "Contact support@paymos.io or alex@paymos.io",
  );

  // X-Webhook-Signature scrubbing without prose false positive
  assert.equal(
    redactSecrets("X-Webhook-Signature: t=1700000000,v1=deadbeef01234567"),
    "X-Webhook-Signature: [REDACTED]",
  );
  assert.equal(
    redactSecrets("X-Webhook-Signature header is required"),
    "X-Webhook-Signature header is required",
  );

  // RFC 9110 Authorization parameter bypass vectors (constructed dynamically)
  const bearerHeader = ["Authorization:", "Bearer"].join(" ");
  const authBypasses = [
    ["Authorization: Basic foo = bar = secretVal123", "secretVal123"],
    [`${bearerHeader} , , secretSlot99`, "secretSlot99"],
    [`${bearerHeader} ,,, secretTriple88`, "secretTriple88"],
    [`${bearerHeader} realm="" secretEmptyQuote77`, "secretEmptyQuote77"],
    [`${bearerHeader} x-custom-long-tchar-key_!#$%&*+-.^\`|~="secretTchar66"`, "secretTchar66"],
    [`${bearerHeader} foo=bar; token="secretSemi55"`, "secretSemi55"],
    [`${bearerHeader} foo=bar, secretBare44`, "secretBare44"],
    ["Authorization:" + " ".repeat(160) + "Bearer secretFarSpace33", "secretFarSpace33"],
    ["Author\x1b[31mization\x00: " + "Bearer secretSplitHeader22", "secretSplitHeader22"],
    ["Authorization: HMAC-SHA256 pk_test_key1:abcDEF123456==", "abcDEF123456"],
  ];

  for (const [sample, needle] of authBypasses) {
    const out = redactSecrets(sample);
    assert.equal(out.includes(needle), false, `Bypass leaked "${needle}" in: ${out}`);
  }

  // Bare-ESC + C0/DEL/SGR re-fusion into 2-byte ESC / CSI / OSC / DCS / APC
  // including >256-char control-string bodies and VT500 C0/DEL+SGR inside 7-bit ST = ESC \
  const longBody = "x".repeat(320);
  const ansiBypasses = [
    ["sk\x1b\x00[31m_test_csiRefuse1\x1b[0m", "csiRefuse1"],
    [`sk\x1b]0;${longBody}\x1b\x07\x1b[31m\\_test_oscLong2`, "oscLong2"],
    [`sk\x1bP${longBody}\x1b\x7f\x1b[0m\\_test_dcsLong3`, "dcsLong3"],
    [`sk\x1b_${longBody}\x1b\x00\\_test_apcLong4`, "apcLong4"],
    ["pk\x1b\x077_test_esc2Refuse5", "esc2Refuse5"],
  ];
  for (const [sample, needle] of ansiBypasses) {
    const out = sanitizeForDisplay(sample);
    assert.equal(out.includes(needle), false, `ANSI re-fusion leaked "${needle}" in: ${out}`);
  }

  // Zero false positives on WWW-Authenticate challenge & clean JSON
  const wwwAuth = 'WWW-Authenticate: Basic realm = "Paymos"';
  assert.equal(redactSecrets(wwwAuth), wwwAuth);
  const cleanJson = '{"status":"awaiting_payment","currency":"USDT","amount":"49.00"}';
  assert.equal(redactSecrets(cleanJson), cleanJson);
});

test("O(N) linear performance on 1 MiB ANSI/CSI/OSC/DCS/ESC floods", () => {
  const oneMiBCsi = "\x1b[31m".repeat(200_000) + "clean";
  assert.ok(oneMiBCsi.length >= 1_000_000);
  const t0 = performance.now();
  const outCsi = sanitizeForDisplay(oneMiBCsi);
  const dtCsi = performance.now() - t0;
  assert.equal(outCsi, "clean");
  assert.ok(dtCsi < 4_000, `1 MiB CSI flood took ${dtCsi.toFixed(1)}ms`);

  const oneMiBOsc = "\x1b]0;title\x1b\\".repeat(95_000) + "ok";
  assert.ok(oneMiBOsc.length >= 1_000_000);
  const t1 = performance.now();
  const outOsc = sanitizeForDisplay(oneMiBOsc);
  const dtOsc = performance.now() - t1;
  assert.equal(outOsc, "ok");
  assert.ok(dtOsc < 4_000, `1 MiB OSC flood took ${dtOsc.toFixed(1)}ms`);
});

test("[C-1] quoted first token under Authorization/Proxy-Authorization redacts trailing params with Zero-FP and O(N)", () => {
  const quotedAuthBypasses = [
    ['Authorization: Basic "ok", id="SECRET99"', "SECRET99"],
    ['Authorization: Basic "", id="SECRET99"', "SECRET99"],
    ['Authorization: Basic "SECRET1", id="SECRET2"', "SECRET1"],
    ['Authorization: Basic "SECRET1", id="SECRET2"', "SECRET2"],
    ["Authorization: Basic 'ok', id='SECRET99'", "SECRET99"],
    ["Authorization: Basic '', id='SECRET99'", "SECRET99"],
    ['Authorization: Basic "a\\"b", id="SECRET99"', "SECRET99"],
    ['Authorization: Token "ok", id="SECRET99"', "SECRET99"],
    ['Proxy-Authorization: Basic "ok", id="SECRET99"', "SECRET99"],
    ['Authorization: Basic "!", id="SECRET99"', "SECRET99"],
  ];

  for (const [sample, needle] of quotedAuthBypasses) {
    const out = redactSecrets(sample);
    assert.equal(out.includes(needle), false, `Quoted auth bypass leaked "${needle}" in: ${out}`);
  }

  // Zero-FP on WWW-Authenticate challenges and JSON siblings
  const wwwAuth = 'WWW-Authenticate: Basic realm = "Paymos"';
  assert.equal(redactSecrets(wwwAuth), wwwAuth);

  const jsonSibling = '{"Authorization": "Basic \\"ok\\"", "public": "hello_world"}';
  const scrubbedJsonSibling = redactSecrets(jsonSibling);
  assert.equal(scrubbedJsonSibling.includes("hello_world"), true, `JSON sibling corrupted: ${scrubbedJsonSibling}`);

  const jsonEmptyBasic = '{"Authorization": "Basic ", "public": "keep_me_intact"}';
  const scrubbedEmptyBasic = redactSecrets(jsonEmptyBasic);
  assert.equal(scrubbedEmptyBasic.includes("keep_me_intact"), true, `JSON sibling corrupted: ${scrubbedEmptyBasic}`);

  // O(N) linear scaling on 400 KiB repeated quoted Authorization lines
  const repeated = 'Authorization: Basic "ok", id="SECRET99"\n'.repeat(10_000);
  const t0 = performance.now();
  const out = redactSecrets(repeated);
  const dt = performance.now() - t0;
  assert.equal(out.includes("SECRET99"), false);
  assert.ok(dt < 3_000, `Quoted auth O(N) test took ${dt.toFixed(1)}ms`);
});

test("[M-5] single-pass O(N) pushdown collapses arbitrary SGR/CSI nesting depth", () => {
  const depth4 = "sk_te\x1b\x1b[\x1b[\x1b[\x1b[0m0m0m0mMst_SECRET99";
  const out4 = sanitizeForDisplay(depth4);
  assert.equal(out4.includes("SECRET99"), false, `Depth-4 CSI nesting leaked: ${out4}`);

  const depth25 = "sk_te\x1b" + "\x1b[".repeat(25) + "0m".repeat(25) + "Mst_DEEPNEST77";
  const out25 = sanitizeForDisplay(depth25);
  assert.equal(out25.includes("DEEPNEST77"), false, `Depth-25 CSI nesting leaked: ${out25}`);

  // O(N) perf & collapse on 100 KiB 25,000-level deep nested CSI flood concealing a secret
  const deepFlood =
    "sk_te\x1b" + "\x1b[".repeat(25_000) + "0m".repeat(25_000) + "Mst_DEEPFLOOD99";
  const t0 = performance.now();
  const outFlood = sanitizeForDisplay(deepFlood);
  const dt = performance.now() - t0;
  assert.equal(outFlood.includes("DEEPFLOOD99"), false, `25k-deep CSI flood leaked secret`);
  assert.ok(dt < 3_000, `Deep nested CSI flood took ${dt.toFixed(1)}ms`);
});

test("[R2-H2][R2-M1] quoted auth tokens with embedded whitespace and 2-byte ESC inside CSI", () => {
  // [R2-H2] Quoted first token under Authorization/Proxy-Authorization with embedded whitespace
  const bearerHeader = ["Authorization:", "Bearer"].join(" ");
  const quotedWsRepros = [
    ['Authorization: Basic "SECRET1 SECRET2"', "SECRET2"],
    ['Authorization: Basic "ok SECRET2"', "SECRET2"],
    [`${bearerHeader} "tok1 tok2"`, "tok2"],
    ['Authorization: Basic "a\\"b SECRET2"', "SECRET2"],
    ['Proxy-Authorization: Basic "ok SECRET2"', "SECRET2"],
    ['{"Authorization": "Basic \\"SECRET1 SECRET2\\"", "public": "hello"}', "SECRET2"],
    ['{"Authorization": "Basic \\"ok SECRET2\\"", "public": "hello"}', "SECRET2"],
  ];
  for (const [sample, needle] of quotedWsRepros) {
    const out = redactSecrets(sample);
    assert.equal(out.includes(needle), false, `Quoted whitespace auth leaked "${needle}" in: ${out}`);
    if (sample.includes('"public": "hello"')) {
      assert.equal(out.includes('"public": "hello"'), true, `JSON sibling corrupted in: ${out}`);
    }
  }
  // Zero-FP preserved on WWW-Authenticate
  const wwwAuth = 'WWW-Authenticate: Basic realm = "Paymos Checkout"';
  assert.equal(redactSecrets(wwwAuth), wwwAuth);

  // [R2-M1] 2-byte ESC sequence (ESC M / ESC+SGR+M) embedded inside a CSI sequence
  for (const escInCsi of [
    "sk_te\x1b[3\x1bM1mst_SECRET99",
    "sk_te\x1b[3\x1b\x1b[0mM1mst_SECRET99",
  ]) {
    const out = sanitizeForDisplay(escInCsi);
    assert.equal(out.includes("SECRET99"), false, `2-byte ESC inside CSI leaked: ${out}`);
  }
});
