import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  computeBodyHash,
  parseProblemDetails,
  PaymosMerchantSigner,
  signPaymosRequest,
  validateApiPath,
  validateCreateInvoiceInput,
  validateCreateRefundInput,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../dist/esm/server.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CONTRACT_PATH = resolve(__dirname, "fixtures", "contract.json");
const EXPECTED_CONTRACT_SHA256 =
  "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";
const CONTRACT_TEXT = readFileSync(CONTRACT_PATH, "utf8");
const CONTRACT_NORMALIZED_BYTES = Buffer.from(CONTRACT_TEXT.replace(/\r\n/g, "\n"), "utf8");
const CONTRACT = JSON.parse(CONTRACT_TEXT);

function getPathValue(obj, path) {
  let cur = obj;
  for (const key of path) {
    assert.ok(cur !== null && typeof cur === "object", `Missing container for path ${path.join(".")}`);
    cur = cur[key];
  }
  return cur;
}

test("contract.json fixture matches exact canonical SHA-256 byte-for-byte", () => {
  const sha = createHash("sha256").update(CONTRACT_NORMALIZED_BYTES).digest("hex");
  assert.equal(sha, EXPECTED_CONTRACT_SHA256);
  assert.equal(CONTRACT.base_url, "https://api.paymos.io");
});

test("request signing vectors (3/3): post_signing, post_empty_body_signing, get_query_signing", () => {
  // 1. post_signing
  const postVec = CONTRACT.vectors.post_signing;
  const signer = new PaymosMerchantSigner({
    apiKey: postVec.api_key,
    apiSecret: postVec.api_secret,
  });
  const postSigned = signer.sign({
    timestamp: postVec.timestamp,
    method: postVec.method,
    path: postVec.path,
    query: postVec.query,
    body: postVec.body,
  });
  assert.equal(postSigned.bodyHash, postVec.body_sha256);
  assert.equal(postSigned.signature, postVec.signature);
  assert.equal(postSigned.authorization, postVec.authorization);
  assert.equal(postSigned.headers.Authorization, postVec.authorization);
  assert.equal(postSigned.headers["X-Request-Timestamp"], postVec.timestamp);

  // 2. post_empty_body_signing (empty body hashes to "", NEVER sha256("") = e3b0c442...)
  const emptyVec = CONTRACT.vectors.post_empty_body_signing;
  assert.equal(computeBodyHash(""), "");
  assert.equal(computeBodyHash(undefined), "");
  assert.equal(computeBodyHash(new Uint8Array(0)), "");
  const emptySigned = signPaymosRequest({
    apiKey: emptyVec.api_key,
    apiSecret: emptyVec.api_secret,
    timestamp: emptyVec.timestamp,
    method: emptyVec.method,
    path: emptyVec.path,
    query: emptyVec.query,
    body: emptyVec.body,
  });
  assert.equal(emptySigned.bodyHash, "");
  assert.equal(emptySigned.signature, emptyVec.signature);
  assert.equal(emptySigned.authorization, emptyVec.authorization);

  // 3. get_query_signing (RFC 3986 encode-before-sort with repeated values)
  const getVec = CONTRACT.vectors.get_query_signing;
  const getSigned = signPaymosRequest({
    apiKey: getVec.api_key,
    apiSecret: getVec.api_secret,
    timestamp: getVec.timestamp,
    method: getVec.method,
    path: getVec.path,
    query: {
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    },
    body: getVec.body,
  });
  assert.equal(getSigned.query, getVec.query);
  assert.equal(getSigned.signature, getVec.signature);
});

test("webhook conformance vectors (17/17): primary webhook + all 16 TON v1/v2 raw/friendly vectors", () => {
  // Primary webhook vector
  const whVec = CONTRACT.vectors.webhook;
  const whRes = verifyPaymosWebhook({
    secret: whVec.secret,
    signatureHeader: whVec.header,
    rawBody: whVec.raw_body,
    nowSeconds: whVec.now,
    toleranceSeconds: whVec.tolerance_seconds,
    strictEventType: true,
  });
  assert.equal(whRes.ok, true);
  assert.equal(whRes.verification.matchedIndex, 1);
  assert.equal(whRes.event.event_id, "evt_123");
  assert.equal(whRes.event.event_type, "invoice.paid");

  // All 16 TON webhook vectors (raw, friendly, v1, v2)
  const ton = CONTRACT.vectors.ton_webhooks;
  assert.equal(ton.vectors.length, 16);
  for (const vec of ton.vectors) {
    const res = verifyPaymosWebhook({
      secret: ton.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: ton.now,
      toleranceSeconds: 300,
      strictEventType: true,
    });
    assert.equal(res.ok, true, `TON vector ${vec.name} failed`);
    assert.equal(res.event.event_id, vec.event_id);
    assert.equal(res.event.event_type, vec.event_type);
    assert.equal(res.event.version, vec.version);
    for (const assertion of vec.expect) {
      assert.deepEqual(
        getPathValue(res.event.data, assertion.path),
        assertion.value,
        `TON vector ${vec.name} path ${assertion.path.join(".")}`,
      );
    }
  }

  // Invalid signature rejected uniformly
  const badSig = verifyPaymosWebhookSignature({
    secret: whVec.secret,
    signatureHeader: "t=1700000000,v1=" + "0".repeat(64),
    rawBody: whVec.raw_body,
    nowSeconds: whVec.now,
    toleranceSeconds: whVec.tolerance_seconds,
  });
  assert.equal(badSig.valid, false);
});

test("problem_details, invoice products_wire, and refunds contract vectors", () => {
  // Flat & multi RFC 9457 ProblemDetails
  const flat = parseProblemDetails(JSON.stringify(CONTRACT.vectors.problem_details.flat));
  assert.ok(flat);
  assert.equal(flat.status, 409);
  assert.equal(flat.code, "conflict");
  assert.equal(flat.field, "client_request_id");

  const multi = parseProblemDetails(JSON.stringify(CONTRACT.vectors.problem_details.multi));
  assert.ok(multi);
  assert.equal(multi.status, 400);
  assert.equal(multi.code, "validation_failed");
  const firstError = multi.errors?.at(0);
  assert.ok(firstError);
  assert.equal(firstError.code, "field_required");
  assert.equal(firstError.field, "address");

  // Invoice create product vectors
  for (const name of [
    "create_single_product",
    "create_multi_product",
    "legacy_without_products",
    "null_products",
  ]) {
    const vec = CONTRACT.vectors.invoices[name];
    const validated = validateCreateInvoiceInput(vec.body);
    assert.equal(validated.project_id, vec.body.project_id);
    assert.equal(validated.amount, vec.body.amount);
    assert.equal(validated.currency, vec.body.currency);
    assert.equal(validated.external_order_id, vec.body.external_order_id);
  }

  // Refund vectors & rejected fields
  const refundCreate = validateCreateRefundInput(CONTRACT.vectors.refunds.create.body);
  assert.equal(refundCreate.mode, "full");
  const refundOverpay = validateCreateRefundInput(CONTRACT.vectors.refunds.overpayment.body);
  assert.equal(refundOverpay.mode, "overpayment");
  for (const forbidden of CONTRACT.vectors.refunds.create.rejected_fields) {
    assert.throws(
      () =>
        validateCreateRefundInput({
          ...CONTRACT.vectors.refunds.create.body,
          [forbidden]: "10.00",
        }),
      RangeError,
      `Expected rejected refund field ${forbidden} to throw`,
    );
  }
});

test("validateApiPath rejects matrix params (; / %3B / %253B), traversal, /v1/time signing, and bad keys", () => {
  assert.equal(validateApiPath("/v1/invoices/inv_123"), "/v1/invoices/inv_123");
  for (const badPath of [
    "/v1/invoices;jsessionid=1",
    "/v1/invoices%3Bmatrix=1",
    "/v1/invoices%3bmatrix=1",
    "/v1/invoices%253Bmatrix=1",
    "/v1/invoices/../balances",
    "/v1/invoices/%2e%2e/balances",
    "/v1//invoices",
    "/v1/invoices?limit=1",
    "/v1/invoices#frag",
  ]) {
    assert.throws(() => validateApiPath(badPath), RangeError, `Should reject ${badPath}`);
  }

  // Reject signing unsigned /v1/time
  assert.throws(
    () =>
      signPaymosRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: 1700000000,
        method: "GET",
        path: "/v1/time",
      }),
    RangeError,
  );

  // Reject rs_* secret, wgt_* key, environment mismatch, and wrong key scope
  assert.throws(
    () => new PaymosMerchantSigner({ apiKey: "pk_test_key", apiSecret: "rs_test_wrong" }),
    RangeError,
  );
  assert.throws(
    () => new PaymosMerchantSigner({ apiKey: "wgt_token123", apiSecret: "sk_test_secret" }),
    RangeError,
  );
  assert.throws(
    () => new PaymosMerchantSigner({ apiKey: "pk_live_key", apiSecret: "sk_test_secret" }),
    RangeError,
  );
  assert.throws(
    () =>
      signPaymosRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: 1700000000,
        method: "GET",
        path: "/v1/balances",
      }),
    RangeError,
  );
  assert.throws(
    () =>
      signPaymosRequest({
        apiKey: "rk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: 1700000000,
        method: "POST",
        path: "/v1/invoices",
      }),
    RangeError,
  );
});
