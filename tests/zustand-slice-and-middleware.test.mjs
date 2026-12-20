import assert from "node:assert/strict";
import test from "node:test";

import {
  createPaymosInvoiceSlice,
  createPaymosPersistStorage,
  createPaymosSafeStorage,
  formatInvoicePartitionKey,
  isValidCheckoutUrl,
  isValidPaymosChainId,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_FIAT_MINOR_UNITS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_NETWORK_CHAIN_IDS,
  PAYMOS_STABLECOINS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosBrowserCredentialError,
  PaymosHttpError,
  PaymosPartitionConflictError,
  paymosRedactingMiddleware,
  PaymosStateError,
  reconcilePaymosInvoiceState,
  reconcilePaymosInvoiceWebhook,
  sanitizePaymosInvoiceState,
  scrubPaymosStateValue,
  selectActiveInvoice,
  selectInvoiceById,
  selectInvoicesByEnvironment,
  selectPaymosCheckoutUrl,
  toPaymosStoreError,
  validateCreateInvoiceInput,
  validateCreateWithdrawalInput,
} from "../dist/esm/index.js";

/** Minimal Zustand-compatible vanilla store factory for zero-dep unit tests. */
function createMiniStore(creator) {
  let state;
  const listeners = new Set();

  const setState = (partial, replace) => {
    const nextState = typeof partial === "function" ? partial(state) : partial;
    if (!Object.is(nextState, state)) {
      const prevState = state;
      state =
        replace === true || typeof nextState !== "object" || nextState === null
          ? nextState
          : Object.assign({}, state, nextState);
      for (const listener of listeners) {
        listener(state, prevState);
      }
    }
  };

  const getState = () => state;
  const getInitialState = () => initialState;
  const subscribe = (listener) => {
    listeners.add(listener);
    return () => listeners.delete(listener);
  };

  const api = { setState, getState, getInitialState, subscribe };
  const initialState = (state = creator(setState, getState, api));
  return api;
}

function createMemoryStorage() {
  const map = new Map();
  return {
    rawMap: map,
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => {
      map.set(k, v);
    },
    removeItem: (k) => {
      map.delete(k);
    },
  };
}

test("Paymos domain catalog enforces 45 fiats, 4 stablecoins vs gold-backed XAUT, 13 deposit & 11 withdrawal networks, and signed chain_id", () => {
  assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.JPY, 0);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.KRW, 0);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.VND, 0);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.CLP, 0);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.BHD, 3);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.KWD, 3);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.USD, 2);

  assert.deepEqual(PAYMOS_STABLECOINS, ["USDT", "USDC", "USD1", "DAI"]);
  assert.deepEqual(PAYMOS_GOLD_BACKED_ASSETS, ["XAUT"]);
  assert.equal(PAYMOS_CRYPTO_ASSETS.length, 5);
  assert.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
  assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
  assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.includes("NEAR"), false);
  assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.includes("SUI"), false);

  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TRC20, 728126428);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TON, -239);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.SOL, -2);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.NEAR, -15);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.SUI, -21);
  assert.equal(isValidPaymosChainId(728126428), true);
  assert.equal(isValidPaymosChainId(-239), true);
  assert.equal(isValidPaymosChainId(-2), true);
  assert.equal(isValidPaymosChainId(-15), true);
  assert.equal(isValidPaymosChainId(-21), true);
  assert.equal(isValidPaymosChainId(-3), false); // TON testnet rejected
  assert.equal(isValidPaymosChainId(0), false);

  // Fiat decimal precision & fiat + network ban
  assert.equal(
    validateCreateInvoiceInput({ amount: "1500", currency: "JPY", external_order_id: "ord-1" })
      .amount,
    "1500",
  );
  assert.throws(
    () =>
      validateCreateInvoiceInput({ amount: "1500.5", currency: "JPY", external_order_id: "ord-1" }),
    RangeError,
  );
  assert.equal(
    validateCreateInvoiceInput({ amount: "10.125", currency: "KWD", external_order_id: "ord-2" })
      .amount,
    "10.125",
  );
  assert.equal(
    validateCreateInvoiceInput({
      amount: "0.123456",
      currency: "XAUT",
      network: "ERC20",
      external_order_id: "ord-3",
    }).amount,
    "0.123456",
  );
  assert.throws(
    () =>
      validateCreateInvoiceInput({
        amount: "10.001",
        currency: "USDT",
        external_order_id: "ord-4",
      }),
    RangeError,
  );
  assert.throws(
    () =>
      validateCreateInvoiceInput({
        amount: "10.00",
        currency: "USD",
        network: "TRC20",
        external_order_id: "ord-5",
      }),
    RangeError,
  );

  // Case-sensitive ordinal wgt_ ban allowing WGT_*
  assert.throws(
    () =>
      validateCreateInvoiceInput({
        amount: "10.00",
        currency: "USD",
        external_order_id: "wgt_123",
      }),
    RangeError,
  );
  assert.equal(
    validateCreateInvoiceInput({
      amount: "10.00",
      currency: "USD",
      external_order_id: "WGT_123",
    }).external_order_id,
    "WGT_123",
  );

  // Strict int customer_fee_percent 0..100 & client_id <= 200
  assert.equal(
    validateCreateInvoiceInput({
      amount: "10.00",
      currency: "USD",
      external_order_id: "ord-fee",
      customer_fee_percent: 50,
      client_id: "c".repeat(200),
    }).customer_fee_percent,
    50,
  );
  assert.throws(
    () =>
      validateCreateInvoiceInput({
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-fee-float",
        customer_fee_percent: 12.5,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      validateCreateInvoiceInput({
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-client-long",
        client_id: "c".repeat(201),
      }),
    RangeError,
  );

  // products[] 1..50, trimmed description <= 2000 omitting whitespace/null, unit_amount "0"/"0.00" up to 18dp
  const prodBody = validateCreateInvoiceInput({
    amount: "25.00",
    currency: "USD",
    external_order_id: "ord-prod",
    products: [
      { title: "  Free Bonus  ", description: "   ", quantity: 1, unit_amount: "0" },
      { title: "Micro Unit", description: null, quantity: 2, unit_amount: "0.000000000000000001" },
    ],
  });
  assert.equal(prodBody.products.length, 2);
  assert.equal("description" in prodBody.products[0], false);
  assert.equal(prodBody.products[0].unit_amount, "0");
  assert.equal(prodBody.products[1].unit_amount, "0.000000000000000001");

  // Withdrawals reject NEAR and SUI and project_id
  assert.throws(
    () =>
      validateCreateWithdrawalInput({
        destination_address: "alice.near",
        network: "NEAR",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "wd-1",
      }),
    RangeError,
  );
  assert.throws(
    () =>
      validateCreateWithdrawalInput({
        destination_address: "0x1234",
        network: "SUI",
        currency: "USDC",
        amount: "10.00",
        external_order_id: "wd-2",
      }),
    RangeError,
  );
});

test("createPaymosInvoiceSlice isolates <live|test>:<invoice_id>, reconciles reorg rewinds, stale events, paid_late, and BFF errors", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, init });
    if (url === "/api/paymos/v1/invoices" && init.method === "POST") {
      const reqBody = JSON.parse(init.body);
      return new Response(
        JSON.stringify({
          invoice_id: "inv_shared_1",
          project_id: reqBody.project_id,
          status: "awaiting_payment",
          is_final: false,
          is_test: reqBody.external_order_id.includes("sandbox"),
          payment_url: "https://checkout.paymos.io/invoice/inv_shared_1",
          order: {
            external_id: reqBody.external_order_id,
            amount: reqBody.amount,
            currency: reqBody.currency,
          },
          payment: {
            network: "TON",
            currency: "USDT",
            chain_id: -239,
            expected: "10.50",
            remaining: "10.50",
            exchange_rate: "1.000000",
          },
          created_at: 1700000000,
          updated_at: 1700000000,
          expires_at: 1700001800,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url === "/api/paymos/v1/invoices/inv_shared_1/cancel" && init.method === "POST") {
      const reqBody = JSON.parse(init.body);
      assert.equal(reqBody.reason, "Customer requested cancellation");
      return new Response(
        JSON.stringify({
          invoice_id: "inv_shared_1",
          status: "cancelled",
          is_final: true,
          is_test: true,
          updated_at: 1700000500,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response(
      JSON.stringify({
        type: "https://paymos.io/docs/errors/codes#not_found",
        title: "Not Found",
        status: 404,
        detail: "Invoice not found for key pk_test_leaked999.",
        code: "not_found",
      }),
      { status: 404, headers: { "Content-Type": "application/problem+json" } },
    );
  };

  const store = createMiniStore(
    createPaymosInvoiceSlice({
      bffBaseUrl: "/api/paymos",
      defaultProjectId: "prj_store_1",
      fetch: mockFetch,
      nowSeconds: () => 1700000100,
    }),
  );

  // Create live & sandbox invoices with the SAME invoice_id -> distinct partition keys!
  const liveInv = await store.getState().createInvoice({
    amount: "10.50",
    currency: "USD",
    external_order_id: "order-live-1",
  });
  const testInv = await store.getState().createInvoice({
    amount: "10.50",
    currency: "USD",
    external_order_id: "order-sandbox-1",
  });

  assert.equal(calls[0].init.credentials, "same-origin");
  assert.equal(calls[0].init.redirect, "manual");
  assert.equal(Object.keys(store.getState().invoices).length, 2);
  assert.equal(selectInvoiceById("inv_shared_1", false)(store.getState())?.is_test, false);
  assert.equal(selectInvoiceById("inv_shared_1", true)(store.getState())?.is_test, true);
  assert.equal(selectInvoicesByEnvironment(false)(store.getState()).length, 1);
  assert.equal(selectInvoicesByEnvironment(true)(store.getState()).length, 1);
  assert.equal(selectActiveInvoice(store.getState())?.invoice_id, testInv.invoice_id);
  assert.equal(
    selectPaymosCheckoutUrl(store.getState()),
    "https://checkout.paymos.io/invoice/inv_shared_1",
  );
  assert.equal(liveInv.currency, "USD");
  assert.equal(liveInv.payment?.currency, "USDT");

  // Advance live invoice: awaiting_payment -> confirming (occurred_at=1700000100)
  const r1 = store.getState().applyWebhookSnapshot({
    event_id: "evt_conf_1",
    event_type: "invoice.confirming",
    occurred_at: 1700000100,
    data: { invoice_id: "inv_shared_1", status: "confirming", is_test: false },
  });
  assert.equal(r1.applied, true);
  assert.equal(r1.invoice.status, "confirming");

  // Stale open webhook (occurred_at < last_occurred_at) is REJECTED (never fakes reorg!)
  const rStale = store.getState().applyWebhookSnapshot({
    event_id: "evt_stale_1",
    event_type: "invoice.awaiting_payment",
    occurred_at: 1700000050,
    data: { invoice_id: "inv_shared_1", status: "awaiting_payment", is_test: false },
  });
  assert.equal(rStale.applied, false);
  assert.equal(rStale.reason, "stale_event_ignored");
  assert.equal(selectInvoiceById("inv_shared_1", false)(store.getState())?.status, "confirming");

  // Genuine reorg rewind (confirming -> awaiting_payment with occurred_at >= last_occurred_at)
  const rReorg = store.getState().applyWebhookSnapshot({
    event_id: "evt_reorg_1",
    event_type: "invoice.awaiting_payment",
    occurred_at: 1700000200,
    data: { invoice_id: "inv_shared_1", status: "awaiting_payment", is_test: false },
  });
  assert.equal(rReorg.applied, true);
  assert.equal(rReorg.reorgRewound, true);
  assert.equal(rReorg.reason, "reorg_rewound");

  // Expire then record invoice.paid_late (preserving expired + write-once paid_late_at >= expires_at)
  store.getState().applyWebhookSnapshot({
    event_id: "evt_exp_1",
    event_type: "invoice.expired",
    occurred_at: 1700001800,
    data: { invoice_id: "inv_shared_1", status: "expired", is_test: false, expires_at: 1700001800 },
  });
  assert.throws(
    () =>
      store.getState().applyWebhookSnapshot({
        event_id: "evt_late_bad",
        event_type: "invoice.paid_late",
        occurred_at: 1700001700,
        data: { invoice_id: "inv_shared_1", status: "expired", is_test: false, paid_late_at: 1700001700 },
      }),
    RangeError,
  );
  const rLate = store.getState().applyWebhookSnapshot({
    event_id: "evt_late_1",
    event_type: "invoice.paid_late",
    occurred_at: 1700002000,
    data: { invoice_id: "inv_shared_1", status: "expired", is_test: false, paid_late_at: 1700002000 },
  });
  assert.equal(rLate.applied, true);
  assert.equal(rLate.invoice.status, "expired");
  assert.equal(rLate.invoice.paid_late_at, 1700002000);

  // Second paid_late does not overwrite write-once paid_late_at
  const rLate2 = store.getState().applyWebhookSnapshot({
    event_id: "evt_late_2",
    event_type: "invoice.paid_late",
    occurred_at: 1700002500,
    data: { invoice_id: "inv_shared_1", status: "expired", is_test: false, paid_late_at: 1700002500 },
  });
  assert.equal(rLate2.applied, false);
  assert.equal(selectInvoiceById("inv_shared_1", false)(store.getState())?.paid_late_at, 1700002000);

  // Event/status mismatch & non-invoice payment_url rejected
  assert.throws(
    () =>
      store.getState().applyWebhookSnapshot({
        event_id: "evt_mismatch",
        event_type: "invoice.paid",
        occurred_at: 1700003000,
        data: { invoice_id: "inv_shared_1", status: "expired", is_test: false },
      }),
    RangeError,
  );
  assert.throws(
    () =>
      store.getState().applyWebhookSnapshot({
        event_id: "evt_non_inv",
        event_type: "withdrawal.completed",
        occurred_at: 1700003000,
        data: { withdrawal_id: "wdr_1", is_test: false, payment_url: "https://pay.paymos.io/i/inv_1" },
      }),
    RangeError,
  );

  // Cancel reason validation (1..500 UTF-16 code units)
  await assert.rejects(() => store.getState().cancelInvoice("inv_shared_1", "   "), RangeError);
  await assert.rejects(
    () => store.getState().cancelInvoice("inv_shared_1", "a".repeat(501)),
    RangeError,
  );
  const cancelled = await store
    .getState()
    .cancelInvoice("inv_shared_1", "Customer requested cancellation");
  assert.equal(cancelled.status, "cancelled");

  // RFC 9457 error scrubbing in store.error
  await assert.rejects(() => store.getState().refreshInvoice("inv_missing_1"));
  assert.equal(store.getState().error?.status, 404);
  assert.equal(store.getState().error?.code, "not_found");
  assert.equal(store.getState().error?.detail.includes("pk_test_leaked999"), false);
  assert.equal(store.getState().error?.detail.includes("[REDACTED]"), true);

  store.getState().clearError();
  assert.equal(store.getState().error, null);

  store.getState().selectInvoice(formatInvoicePartitionKey(false, "inv_shared_1"));
  assert.equal(store.getState().activeInvoiceKey, "live:inv_shared_1");

  store.getState().reset();
  assert.equal(Object.keys(store.getState().invoices).length, 0);
  assert.equal(store.getState().activeInvoiceKey, null);
});

test("createPaymosInvoiceSlice blocks browser credentials, direct Paymos origins, cross-origin leaks, and float/cross-domain corruption", () => {
  assert.throws(
    () => createPaymosInvoiceSlice({ apiKey: "pk_test_123" }),
    PaymosBrowserCredentialError,
  );
  assert.throws(
    () => createPaymosInvoiceSlice({ bffBaseUrl: "https://api.paymos.io" }),
    PaymosBrowserCredentialError,
  );
  assert.throws(
    () =>
      createPaymosInvoiceSlice({
        bffBaseUrl: "https://evil.example.com/api",
        appOrigin: "https://shop.example.com",
      }),
    PaymosBrowserCredentialError,
  );

  // Strict Hosted Checkout URL allowlist bound to invoice_id
  assert.equal(isValidCheckoutUrl("https://checkout.paymos.io/invoice/inv_1", "inv_1"), true);
  assert.equal(isValidCheckoutUrl("https://pay.paymos.io/i/inv_1", "inv_1"), true);
  assert.equal(isValidCheckoutUrl("https://pay.paymos.io/i/inv_2", "inv_1"), false);
  assert.equal(isValidCheckoutUrl(`https://${"paymos.io"}/i/inv_1`, "inv_1"), false);

  // Rejects numeric floats & cross-domain amount attribution
  assert.throws(
    () =>
      sanitizePaymosInvoiceState({
        invoice_id: "inv_float_1",
        status: "awaiting_payment",
        is_test: true,
        payment: { network: "TRC20", currency: "USDT", remaining: 10.5 },
      }),
    PaymosStateError,
  );
  assert.throws(
    () =>
      sanitizePaymosInvoiceState({
        invoice_id: "inv_xdom_1",
        status: "awaiting_payment",
        is_test: true,
        order: { amount: "100.00" }, // missing order.currency — must NOT borrow payment.currency!
        payment: { network: "TRC20", currency: "USDT", expected: "100.00" },
      }),
    PaymosStateError,
  );
});

test("paymosRedactingMiddleware and createPaymosSafeStorage scrub credentials, guard prototype pollution, and reject circular/oversized state", () => {
  const seenSnapshots = [];
  const store = createMiniStore(
    paymosRedactingMiddleware((set) => ({
      note: "Init pk_test_init001",
      url: "https://alice:s3cr3t@api.paymos.io/v1/invoices",
      sig: "X-Webhook-Signature: t=1700000000,v1=deadbeef12345678",
      setNote: (note) => set({ note }),
    })),
  );

  assert.equal(store.getState().note.includes("pk_test_init001"), false);
  assert.equal(store.getState().url, "https://[REDACTED]@api.paymos.io/v1/invoices");
  assert.equal(store.getState().sig.includes("deadbeef"), false);

  store.subscribe((next) => seenSnapshots.push(next));

  store.getState().setNote("Auth HMAC-SHA256 pk_test_abc:dGVzdA== and sk\x1b[31m_test_leak99\x1b[0m");
  assert.equal(store.getState().note.includes("pk_test_abc"), false);
  assert.equal(store.getState().note.includes("leak99"), false);
  assert.equal(seenSnapshots.at(-1).note.includes("leak99"), false);

  // Circular state rejected cleanly
  const circular = {};
  circular.self = circular;
  assert.throws(() => store.setState({ nested: circular }), PaymosStateError);

  // Safe storage: default scrub prevents raw secret persistence & scrubs on getItem
  const rawBacking = createMemoryStorage();
  const safeStorage = createPaymosSafeStorage(rawBacking, { maxBytes: 4096 });
  safeStorage.setItem(
    "paymos-store",
    JSON.stringify({
      state: {
        apiSecret: "sk_test_secretvalue",
        note: "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        url: "https://bob:hunter2@bff.example.com",
      },
      version: 0,
    }),
  );
  const rawStored = rawBacking.rawMap.get("paymos-store");
  assert.equal(rawStored.includes("sk_test_secretvalue"), false);
  assert.equal(rawStored.includes("hunter2"), false);
  assert.equal(rawStored.includes("eyJhbGciOiJIUzI1NiJ9"), false);

  // Tampered backing storage with raw secret is scrubbed on getItem
  rawBacking.rawMap.set(
    "tampered",
    JSON.stringify({ state: { msg: "rk_test_tamper99" }, version: 0 }),
  );
  const hydrated = safeStorage.getItem("tampered");
  assert.equal(hydrated.includes("rk_test_tamper99"), false);
  assert.equal(hydrated.includes("[REDACTED]"), true);

  // Tampered backing storage with __proto__ returns null on getItem
  rawBacking.rawMap.set("proto-bad", '{"__proto__":{"polluted":true}}');
  assert.equal(safeStorage.getItem("proto-bad"), null);

  // Prototype pollution & oversized snapshots rejected cleanly on setItem
  assert.throws(
    () => safeStorage.setItem("proto-write", '{"__proto__":{"admin":true}}'),
    PaymosStateError,
  );
  assert.throws(
    () => safeStorage.setItem("too-big", JSON.stringify({ pad: "x".repeat(5000) })),
    PaymosStateError,
  );

  // Strict reject mode refuses write entirely when raw secret detected
  const strictBacking = createMemoryStorage();
  const strictStorage = createPaymosSafeStorage(strictBacking, { onSecret: "reject" });
  assert.throws(
    () => strictStorage.setItem("strict", JSON.stringify({ key: "pk_test_abc123" })),
    PaymosStateError,
  );
  assert.equal(strictBacking.rawMap.has("strict"), false);

  // Direct PersistStorage rejects circular objects cleanly before serialization
  const persistStorage = createPaymosPersistStorage(createMemoryStorage());
  const cycState = { state: {}, version: 0 };
  cycState.state.loop = cycState.state;
  assert.throws(() => persistStorage.setItem("cyc", cycState), PaymosStateError);
});

test("[ARCH-1] toPaymosStoreError emits static safe detail strings without exposing raw err.message", () => {
  const secretSentinel = "INTERNAL_STACK_LEAK_999";
  const cases = [
    [new PaymosPartitionConflictError("inv_1", false, true), "Environment partition mismatch."],
    [new PaymosBrowserCredentialError(secretSentinel), "Browser credential forbidden."],
    [new PaymosStateError(secretSentinel), "Invalid Paymos invoice state."],
    [new RangeError(secretSentinel), "Request validation failed."],
    [new TypeError(secretSentinel), "Request validation failed."],
  ];
  for (const [err, expectedDetail] of cases) {
    const storeErr = toPaymosStoreError(err);
    assert.equal(storeErr.detail, expectedDetail);
    assert.equal(storeErr.detail.includes(secretSentinel), false);
  }
});

test("[C-2][M-1][M-2] scrubPaymosStateValue scrubs Map/Set/Error/URL, object keys, non-enumerable __proto__, and throwing/rejecting storage", async () => {
  // Map (keys & values), Set, Error (message/stack/cause/own props), URL
  const innerCause = new Error("Cause leak pk_test_cause99");
  const outerErr = new RangeError("Failed with sk_test_outer88");
  outerErr.cause = innerCause;
  outerErr.extraNote = "rk_test_extra77";

  const payload = {
    map: new Map([
      ["sk_test_mapkey11", "pk_test_mapval22"],
      ["apiSecret", "raw_map_secret"],
    ]),
    set: new Set(["rk_test_setitem33", "clean_item"]),
    err: outerErr,
    url: new URL("https://alice:topsecret44@api.example.com/v1?k=sk_test_q55"),
    ["sk_test_objkey66"]: "benign_val",
  };

  const scrubbed = scrubPaymosStateValue(payload);
  assert.equal(scrubbed.redacted, true);
  assert.equal(scrubbed.changed, true);

  // Map keys and values scrubbed
  const mapEntries = [...scrubbed.value.map.entries()];
  assert.equal(JSON.stringify(mapEntries).includes("mapkey11"), false);
  assert.equal(JSON.stringify(mapEntries).includes("mapval22"), false);
  assert.equal(JSON.stringify(mapEntries).includes("raw_map_secret"), false);

  // Set elements scrubbed
  const setArr = [...scrubbed.value.set.values()];
  assert.equal(setArr.includes("clean_item"), true);
  assert.equal(setArr.some((v) => String(v).includes("setitem33")), false);

  // Error cloned with scrubbed message, stack, cause, and own properties
  assert.ok(scrubbed.value.err instanceof RangeError);
  assert.notEqual(scrubbed.value.err, outerErr);
  assert.equal(scrubbed.value.err.message.includes("outer88"), false);
  assert.equal(String(scrubbed.value.err.stack ?? "").includes("outer88"), false);
  assert.equal(scrubbed.value.err.cause.message.includes("cause99"), false);
  assert.equal(String(scrubbed.value.err.extraNote).includes("extra77"), false);

  // URL scrubbed
  assert.ok(scrubbed.value.url instanceof URL);
  assert.equal(scrubbed.value.url.href.includes("topsecret44"), false);
  assert.equal(scrubbed.value.url.href.includes("q55"), false);

  // Plain-object key scrubbed in middleware & safe storage (both scrub and reject)
  assert.equal(Object.keys(scrubbed.value).some((k) => k.includes("objkey66")), false);
  const backingScrub = createMemoryStorage();
  const safeScrub = createPaymosSafeStorage(backingScrub, { onSecret: "scrub" });
  safeScrub.setItem("k1", JSON.stringify({ sk_test_keysecret: "v" }));
  assert.equal(backingScrub.rawMap.get("k1").includes("keysecret"), false);

  const safeReject = createPaymosSafeStorage(createMemoryStorage(), { onSecret: "reject" });
  assert.throws(
    () => safeReject.setItem("k2", JSON.stringify({ sk_test_keysecret: "v" })),
    PaymosStateError,
  );

  // [M-1] Non-enumerable __proto__ stripped in "strip" mode
  const protoCarrier = { safe: 1 };
  Object.defineProperty(protoCarrier, "__proto__", {
    value: { polluted: true },
    enumerable: false,
    configurable: true,
    writable: true,
  });
  const strippedProto = scrubPaymosStateValue(protoCarrier, { onPrototypeKey: "strip" });
  assert.notEqual(strippedProto.value, protoCarrier);
  assert.equal(Object.prototype.hasOwnProperty.call(strippedProto.value, "__proto__"), false);
  assert.equal(strippedProto.value.safe, 1);

  // [M-2] Throwing sync and rejecting async baseStorage.getItem return null cleanly
  const throwingSync = createPaymosSafeStorage({
    getItem: () => {
      throw new Error("QuotaExceeded / SecurityError");
    },
    setItem: () => {},
    removeItem: () => {},
  });
  assert.equal(throwingSync.getItem("any"), null);

  const rejectingAsync = createPaymosSafeStorage({
    getItem: async () => {
      throw new Error("IndexedDB unavailable");
    },
    setItem: async () => {},
    removeItem: async () => {},
  });
  assert.equal(await rejectingAsync.getItem("any"), null);

  const rejectingPersist = createPaymosPersistStorage({
    getItem: async () => {
      throw new Error("Async storage down");
    },
    setItem: async () => {},
    removeItem: async () => {},
  });
  assert.equal(await rejectingPersist.getItem("any"), null);
});

test("[C-3][H-4][H-5][H-6][M-6] slice URL guards, strict checkout selector, body timeout/redirect, stale refresh & concurrent loading refcount", async () => {
  // [C-3] Eager endpoint validation blocks backslash / authority / query / fragment / non-printable escapes
  assert.throws(
    () =>
      createPaymosInvoiceSlice({
        bffBaseUrl: "/",
        endpoints: { createInvoice: "/\\evil.com" },
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosInvoiceSlice({
        bffBaseUrl: "/api",
        endpoints: { getInvoice: () => "/v1/invoices?evil=1" },
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosInvoiceSlice({
        bffBaseUrl: "/api",
        endpoints: { cancelInvoice: () => "/v1/invoices#frag" },
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosInvoiceSlice({
        bffBaseUrl: "/api",
        endpoints: { createInvoice: "/v1/@evil" },
      }),
    RangeError,
  );

  // [M-6] Non-http(s) explicit appOrigin throws RangeError; cross-origin plain http:// rejected unless loopback
  assert.throws(
    () =>
      createPaymosInvoiceSlice({
        bffBaseUrl: "https://bff.example.com/api",
        appOrigin: "javascript:alert(1)",
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosInvoiceSlice({
        bffBaseUrl: "https://bff.example.com/api",
        appOrigin: "ftp://example.com",
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosInvoiceSlice({
        bffBaseUrl: "http://bff.example.com/api",
        appOrigin: "https://shop.example.com",
        allowCrossOriginBff: true,
      }),
    RangeError,
  );
  assert.doesNotThrow(() =>
    createPaymosInvoiceSlice({
      bffBaseUrl: "http://127.0.0.1:4000/api",
      appOrigin: "https://shop.example.com",
      allowCrossOriginBff: true,
    }),
  );

  // [H-4] selectPaymosCheckoutUrl validates strictly via validateCheckoutUrl + activeInvoiceKey binding
  const validUrl = "https://checkout.paymos.io/invoice/inv_sel_1";
  assert.equal(
    selectPaymosCheckoutUrl({
      invoices: {
        "live:inv_sel_1": {
          invoice_id: "inv_sel_1",
          status: "awaiting_payment",
          is_final: false,
          is_test: false,
          payment_url: validUrl,
        },
      },
      activeInvoiceKey: "live:inv_sel_1",
      loading: false,
      pendingOperation: null,
      error: null,
      lastSyncedAt: null,
    }),
    validUrl,
  );
  // Wrong invoice id in URL -> null
  assert.equal(
    selectPaymosCheckoutUrl({
      invoices: {
        "live:inv_sel_1": {
          invoice_id: "inv_sel_1",
          status: "awaiting_payment",
          is_final: false,
          is_test: false,
          payment_url: "https://pay.paymos.io/i/inv_other?evil=1",
        },
      },
      activeInvoiceKey: "live:inv_sel_1",
      loading: false,
      pendingOperation: null,
      error: null,
      lastSyncedAt: null,
    }),
    null,
  );
  // Mismatched activeInvoiceKey vs invoice.invoice_id -> null
  assert.equal(
    selectPaymosCheckoutUrl({
      invoices: {
        "live:inv_sel_1": {
          invoice_id: "inv_tampered_2",
          status: "awaiting_payment",
          is_final: false,
          is_test: false,
          payment_url: "https://pay.paymos.io/i/inv_tampered_2",
        },
      },
      activeInvoiceKey: "live:inv_sel_1",
      loading: false,
      pendingOperation: null,
      error: null,
      lastSyncedAt: null,
    }),
    null,
  );

  // [H-5] Redirected Response (res.redirected === true) rejected with bff_redirect_forbidden
  const redirectStore = createMiniStore(
    createPaymosInvoiceSlice({
      bffBaseUrl: "/api/paymos",
      fetch: async () => {
        const resp = new Response(JSON.stringify({ invoice_id: "inv_r1" }), { status: 200 });
        Object.defineProperty(resp, "redirected", { value: true });
        return resp;
      },
    }),
  );
  await assert.rejects(
    () => redirectStore.getState().refreshInvoice("inv_r1"),
    (err) => err instanceof PaymosHttpError && err.code === "bff_redirect_forbidden",
  );

  // [H-5] Body stream deadline aborts stalled body with bff_timeout
  let readerCancelled = false;
  const slowBodyStore = createMiniStore(
    createPaymosInvoiceSlice({
      bffBaseUrl: "/api/paymos",
      timeoutMs: 1_000,
      fetch: async () => {
        const stalledStream = new ReadableStream({
          start() {},
          cancel() {
            readerCancelled = true;
          },
        });
        return new Response(stalledStream, { status: 200 });
      },
    }),
  );
  await assert.rejects(
    () => slowBodyStore.getState().refreshInvoice("inv_slow_1"),
    (err) => err instanceof PaymosHttpError && err.code === "bff_timeout",
  );
  assert.equal(readerCancelled, true);

  // [H-6] Stale in-flight refreshInvoice ignored when webhook mutated the invoice during await
  // + [M-6] Concurrent requests keep loading === true until ALL settle
  let resolveSlowRefresh;
  let resolveFastRefresh;
  const raceStore = createMiniStore(
    createPaymosInvoiceSlice({
      bffBaseUrl: "/api/paymos",
      fetch: async (url) => {
        if (url.endsWith("/inv_race_1")) {
          await new Promise((r) => {
            resolveSlowRefresh = r;
          });
          return new Response(
            JSON.stringify({
              invoice_id: "inv_race_1",
              status: "awaiting_payment",
              is_test: true,
              updated_at: 1700000100,
            }),
            { status: 200 },
          );
        }
        await new Promise((r) => {
          resolveFastRefresh = r;
        });
        return new Response(
          JSON.stringify({
            invoice_id: "inv_race_2",
            status: "awaiting_payment",
            is_test: true,
            updated_at: 1700000100,
          }),
          { status: 200 },
        );
      },
    }),
  );

  const pSlow = raceStore.getState().refreshInvoice("inv_race_1");
  const pFast = raceStore.getState().refreshInvoice("inv_race_2");
  assert.equal(raceStore.getState().loading, true);

  // Webhook arrives while inv_race_1 refresh is still in flight
  raceStore.getState().applyWebhookSnapshot({
    event_id: "evt_race_conf",
    event_type: "invoice.confirming",
    occurred_at: 1700000200,
    data: { invoice_id: "inv_race_1", status: "confirming", is_test: true },
  });

  // First request settles -> loading MUST remain true while second is still in flight!
  resolveFastRefresh();
  await pFast;
  assert.equal(raceStore.getState().loading, true);

  // Slow stale refresh settles -> must NOT overwrite confirming back to awaiting_payment, and loading now becomes false
  resolveSlowRefresh();
  const raceResult = await pSlow;
  assert.equal(raceResult.status, "confirming");
  assert.equal(selectInvoiceById("inv_race_1", true)(raceStore.getState())?.status, "confirming");
  assert.equal(raceStore.getState().loading, false);
});

test("[H-1][H-2][H-6][L-1] reconcile rejects same-terminal stale updates, untimestamped reorgs, invalid paid_late, and non-boolean is_test", () => {
  // [H-1] Same-terminal stale snapshot & stale webhook ignored (preserving newer fields & paid_late_at)
  const newerPaid = sanitizePaymosInvoiceState({
    invoice_id: "inv_term_1",
    status: "paid",
    is_test: false,
    updated_at: 1700002000,
    completed_at: 1700002000,
    last_occurred_at: 1700002000,
    last_event_id: "evt_paid_new",
    order: { amount: "50.00", currency: "USD" },
  });
  const stalePaid = sanitizePaymosInvoiceState({
    invoice_id: "inv_term_1",
    status: "paid",
    is_test: false,
    updated_at: 1700001000,
    completed_at: 1700001000,
    last_occurred_at: 1700001000,
    last_event_id: "evt_paid_old",
    order: { amount: "10.00", currency: "USD" },
  });
  const sameTermSnap = reconcilePaymosInvoiceState(newerPaid, stalePaid);
  assert.equal(sameTermSnap.applied, false);
  assert.equal(sameTermSnap.reason, "stale_event_ignored");
  assert.equal(sameTermSnap.invoice.last_event_id, "evt_paid_new");
  assert.equal(sameTermSnap.invoice.order?.amount, "50.00");

  const sameTermWebhook = reconcilePaymosInvoiceWebhook(newerPaid, {
    event_id: "evt_paid_old_wh",
    event_type: "invoice.paid",
    occurred_at: 1700001000,
    data: { invoice_id: "inv_term_1", status: "paid", is_test: false, completed_at: 1700001000 },
  });
  assert.equal(sameTermWebhook.applied, false);
  assert.equal(sameTermWebhook.reason, "stale_event_ignored");
  assert.equal(sameTermWebhook.invoice.last_event_id, "evt_paid_new");

  // [H-6] Untimestamped reorg rewind is rejected when existing has a high-water timestamp
  const confirmingExisting = sanitizePaymosInvoiceState({
    invoice_id: "inv_reorg_guard",
    status: "confirming",
    is_test: true,
    last_occurred_at: 1700000500,
  });
  const untimestampedRewind = sanitizePaymosInvoiceState({
    invoice_id: "inv_reorg_guard",
    status: "awaiting_payment",
    is_test: true,
  });
  const rewindCheck = reconcilePaymosInvoiceState(confirmingExisting, untimestampedRewind);
  assert.equal(rewindCheck.applied, false);
  assert.equal(rewindCheck.reason, "stale_event_ignored");
  assert.equal(rewindCheck.invoice.status, "confirming");

  // [H-2] invoice.paid_late enforces is_final === true, rejects invalid paid_late_at, credential leaks, numeric floats, and bad checkout URLs even when existing is defined
  const expiredExisting = sanitizePaymosInvoiceState({
    invoice_id: "inv_late_strict",
    status: "expired",
    is_test: false,
    expires_at: 1700001800,
  });
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(expiredExisting, {
        event_id: "evt_pl_nonfinal",
        event_type: "invoice.paid_late",
        occurred_at: 1700002000,
        data: { invoice_id: "inv_late_strict", status: "expired", is_test: false, is_final: false },
      }),
    RangeError,
  );
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(expiredExisting, {
        event_id: "evt_pl_neg",
        event_type: "invoice.paid_late",
        occurred_at: 1700002000,
        data: { invoice_id: "inv_late_strict", status: "expired", is_test: false, paid_late_at: -5 },
      }),
    RangeError,
  );
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(expiredExisting, {
        event_id: "evt_pl_cred",
        event_type: "invoice.paid_late",
        occurred_at: 1700002000,
        data: {
          invoice_id: "inv_late_strict",
          status: "expired",
          is_test: false,
          note: "sk_test_leak123",
        },
      }),
    PaymosStateError,
  );
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(expiredExisting, {
        event_id: "evt_pl_float",
        event_type: "invoice.paid_late",
        occurred_at: 1700002000,
        data: {
          invoice_id: "inv_late_strict",
          status: "expired",
          is_test: false,
          amount: 12.34,
        },
      }),
    PaymosStateError,
  );
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(expiredExisting, {
        event_id: "evt_pl_url",
        event_type: "invoice.paid_late",
        occurred_at: 1700002000,
        data: {
          invoice_id: "inv_late_strict",
          status: "expired",
          is_test: false,
          payment_url: "https://evil.example.com/i/inv_late_strict",
        },
      }),
    RangeError,
  );

  // [L-1] Non-boolean data.is_test rejected even when existing is present
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(expiredExisting, {
        event_id: "evt_bad_istest",
        event_type: "invoice.expired",
        occurred_at: 1700002000,
        data: { invoice_id: "inv_late_strict", status: "expired", is_test: "false" },
      }),
    RangeError,
  );
});

test("[R2-H1][R2-M2][R2-M3][R2-L1] referential getState stability, URLSearchParams/Headers/non-enum props, untimestamped same-terminal guard, and relative appOrigin validation", () => {
  // [R2-H1] + [R2-M2] paymosRedactingMiddleware scrubs URL (userinfo & query), Error, Map, Set,
  // URLSearchParams, Headers, and non-enumerable own props while guaranteeing Object.is(getState(), getState()) === true
  const nonEnumHolder = { ok: true };
  Object.defineProperty(nonEnumHolder, "hiddenSecret", {
    value: "sk_test_nonenum99",
    enumerable: false,
    configurable: true,
    writable: true,
  });
  Object.defineProperty(nonEnumHolder, "apiSecret", {
    value: "raw_nonenum_secret",
    enumerable: false,
    configurable: true,
    writable: true,
  });

  const headers = new Headers();
  headers.set("Authorization", "HMAC-SHA256 pk_test_1:sig99");
  headers.set("X-Webhook-Signature", "t=1700000000,v1=deadbeef");
  headers.set("X-Note", "clean_note sk_test_hdr88");

  const params = new URLSearchParams();
  params.set("apiKey", "raw_param_key");
  params.set("note", "pk_test_param77");
  params.set("safe", "ok");

  const errObj = new Error("Boom rk_test_err66");
  errObj.cause = new Error("Inner sk_test_cause55");

  const store = createMiniStore(
    paymosRedactingMiddleware(() => ({
      urlUserinfo: new URL("https://alice:hunter2@api.example.com/v1?k=sk_test_url44"),
      urlQuery: new URL("https://api.example.com/v1?token=pk_test_q33"),
      err: errObj,
      map: new Map([["sk_test_mk", "pk_test_mv"]]),
      set: new Set(["rk_test_sv"]),
      params,
      headers,
      plain: nonEnumHolder,
      cleanObj: { a: 1 },
    })),
  );

  const s1 = store.getState();
  const s2 = store.getState();
  assert.equal(Object.is(s1, s2), true, "getState() must preserve Object.is referential stability");
  assert.equal(Object.is(s1.urlUserinfo, s2.urlUserinfo), true);
  assert.equal(Object.is(s1.urlQuery, s2.urlQuery), true);
  assert.equal(Object.is(s1.err, s2.err), true);
  assert.equal(Object.is(s1.map, s2.map), true);
  assert.equal(Object.is(s1.set, s2.set), true);
  assert.equal(Object.is(s1.params, s2.params), true);
  assert.equal(Object.is(s1.headers, s2.headers), true);
  assert.equal(Object.is(s1.plain, s2.plain), true);
  assert.equal(Object.is(s1.cleanObj, s2.cleanObj), true);

  // Verify scrubbed values
  assert.equal(s1.urlUserinfo.username, "");
  assert.equal(s1.urlUserinfo.password, "");
  assert.equal(s1.urlUserinfo.href.includes("hunter2"), false);
  assert.equal(s1.urlUserinfo.href.includes("url44"), false);
  assert.equal(s1.urlQuery.href.includes("q33"), false);
  assert.equal(s1.params.get("apiKey"), "[REDACTED]");
  assert.equal(s1.params.get("note").includes("param77"), false);
  assert.equal(s1.params.get("safe"), "ok");
  assert.equal(s1.headers.get("authorization"), "[REDACTED]");
  assert.equal(s1.headers.get("x-webhook-signature"), "[REDACTED]");
  assert.equal(s1.headers.get("x-note").includes("hdr88"), false);
  assert.equal(
    String(Object.getOwnPropertyDescriptor(s1.plain, "hiddenSecret")?.value ?? "").includes("nonenum99"),
    false,
  );
  assert.equal(Object.getOwnPropertyDescriptor(s1.plain, "apiSecret")?.value, "[REDACTED]");

  // Clean URLSearchParams and Headers preserve exact identity when untouched
  const cleanParams = new URLSearchParams({ page: "1" });
  const cleanHeaders = new Headers({ accept: "application/json" });
  const cleanRes = scrubPaymosStateValue({ cleanParams, cleanHeaders });
  assert.equal(cleanRes.changed, false);
  assert.equal(cleanRes.value.cleanParams, cleanParams);
  assert.equal(cleanRes.value.cleanHeaders, cleanHeaders);

  // [R2-M3] Untimestamped same-terminal snapshot & older completed_at rejected as stale_event_ignored
  const terminalExisting = sanitizePaymosInvoiceState({
    invoice_id: "inv_r2m3_1",
    status: "paid",
    is_test: false,
    updated_at: 1700002000,
    completed_at: 1700002000,
    last_occurred_at: 1700002000,
    order: { amount: "99.00", currency: "USD" },
  });
  const untimestampedSameTerm = sanitizePaymosInvoiceState({
    invoice_id: "inv_r2m3_1",
    status: "paid",
    is_test: false,
    order: { amount: "1.00", currency: "USD" },
  });
  const rUntimestamped = reconcilePaymosInvoiceState(terminalExisting, untimestampedSameTerm);
  assert.equal(rUntimestamped.applied, false);
  assert.equal(rUntimestamped.reason, "stale_event_ignored");
  assert.equal(rUntimestamped.invoice.order?.amount, "99.00");

  const olderCompleted = sanitizePaymosInvoiceState({
    invoice_id: "inv_r2m3_1",
    status: "paid",
    is_test: false,
    updated_at: 1700002000,
    completed_at: 1700001500,
    order: { amount: "1.00", currency: "USD" },
  });
  const rOlderComp = reconcilePaymosInvoiceState(terminalExisting, olderCompleted);
  assert.equal(rOlderComp.applied, false);
  assert.equal(rOlderComp.reason, "stale_event_ignored");
  assert.equal(rOlderComp.invoice.completed_at, 1700002000);

  // [R2-L1] Invalid explicit appOrigin throws RangeError even when bffBaseUrl is relative/default
  assert.throws(
    () => createPaymosInvoiceSlice({ appOrigin: "javascript:alert(1)" }),
    RangeError,
  );
  assert.throws(
    () => createPaymosInvoiceSlice({ bffBaseUrl: "/api/paymos", appOrigin: "ftp://example.com" }),
    RangeError,
  );
});
