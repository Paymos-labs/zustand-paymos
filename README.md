# zustand-paymos

Zero-runtime-dependency TypeScript [Zustand](https://zustand.docs.pmnd.rs/) (`^4.5.0 || ^5.0.0`) store slice, secret-redacting middleware, safe `persist` storage adapter, and Node.js BFF HMAC-SHA256 & webhook server suite for [Paymos](https://paymos.io) custodial crypto payment processing.

## Features

- **100% browser-safe default entrypoint (`zustand-paymos`)** — zero `node:*`, `Buffer`, or `process` imports, zero runtime dependencies, structurally typed for Zustand `^4.5.0 || ^5.0.0` (`zustand`, `zustand/vanilla`, and `zustand/middleware`).
- **Environment-isolated invoice store slice (`createPaymosInvoiceSlice`)** — keys every invoice strictly by `<live|test>:<invoice_id>` so sandbox and live invoices never collide; reconciles all 9 canonical Paymos `InvoiceStatus` states with exact blockchain reorg rewinds (`confirming` / `underpaid_waiting` -> `awaiting_payment`), stale open event rejection (`occurred_at < last_occurred_at`), write-once `invoice.paid_late` (`paid_late_at >= expires_at`), strict fiat-vs-crypto amount separation, string-only monetary fields, and Hosted Checkout URL validation (`https://checkout.paymos.io/invoice/{id}` & `https://pay.paymos.io/i/{id}` bound to `invoice_id`).
- **Automatic Zustand credential redaction (`paymosRedactingMiddleware` & `createPaymosSafeStorage`)** — scrubs Paymos keys (`pk_*`, `rk_*`, `sk_*`, `rs_*`, `whsec_*`), `Authorization` / `HMAC-SHA256`, `X-Webhook-Signature`, URL userinfo, and ANSI/VT500 bypasses across `set`, `setState`, `subscribe`, and `zustand/middleware` `persist` in guaranteed linear `O(N)` time, while blocking prototype pollution (`__proto__`, `constructor`, `prototype`) and circular or oversized (`> 1 MiB`) snapshots.
- **Built-in client-side Paymos domain validation** — covers all 45 ISO 4217 fiat currencies (`0`/`2`/`3` dp), 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2dp) strictly separated from gold-backed `XAUT` (6dp), 13 mainnet deposit networks with signed `chain_id` (`TRC20=728126428`, `TON=-239`, `SOL=-2`, `NEAR=-15`, `SUI=-21`), 11 withdrawal/Payment Channel networks (`NEAR` and `SUI` are deposit-only), fiat + `network` rejection, `external_order_id` (`1..128`, case-sensitive `wgt_` ban allowing `WGT_*`), `customer_fee_percent` (`0..100`), `client_id` (`<= 200`), and `products[]` (`1..50`).
- **Server-only BFF & webhook entrypoint (`zustand-paymos/server`)** — `PaymosMerchantSigner` (passing 20/20 Paymos SDK conformance vectors on `https://api.paymos.io`), `PaymosBffServerClient` covering all canonical `/v1/...` routes, and `verifyPaymosWebhook` / `createPaymosWebhookMiddleware` with branchless constant-time dual-secret HMAC-SHA256 verification, bounded `O(1)` TTL replay protection with 128-bit lease ownership tokens, and canonical RFC 9457 `application/problem+json` error envelopes.

## Installation

```bash
npm install zustand-paymos zustand
```

`zustand` (`^4.5.0 || ^5.0.0`) is an optional peer dependency; `zustand-paymos` ships dual ESM and CJS builds with zero runtime dependencies.

## Quick Start (Browser Store with Zustand v5)

```ts
import { createStore } from "zustand/vanilla";
import { createJSONStorage, persist } from "zustand/middleware";
import {
  createPaymosInvoiceSlice,
  createPaymosSafeStorage,
  paymosRedactingMiddleware,
  selectActiveInvoice,
  selectPaymosCheckoutUrl,
  type PaymosInvoiceSlice,
} from "zustand-paymos";

export const paymosStore = createStore<PaymosInvoiceSlice>()(
  persist(
    paymosRedactingMiddleware(
      createPaymosInvoiceSlice({
        bffBaseUrl: "/api/paymos", // same-origin BFF default; never expose API keys in browser
        defaultProjectId: "prj_live_store",
      }),
    ),
    {
      name: "paymos-checkout-state",
      storage: createJSONStorage(() => createPaymosSafeStorage(window.sessionStorage)),
      partialize: (state) => ({
        invoices: state.invoices,
        activeInvoiceKey: state.activeInvoiceKey,
        lastSyncedAt: state.lastSyncedAt,
      }),
    },
  ),
);

// Create an invoice via your same-origin BFF
const invoice = await paymosStore.getState().createInvoice({
  amount: "49.00",
  currency: "USD",
  external_order_id: "order-1042",
  products: [
    { title: "Pro Plan", description: "Monthly subscription", quantity: 1, unit_amount: "49.00" },
  ],
});

const checkoutUrl = selectPaymosCheckoutUrl(paymosStore.getState());
const active = selectActiveInvoice(paymosStore.getState());

// Reconcile server-verified webhook updates pushed via SSE/WebSocket
paymosStore.getState().applyWebhookSnapshot({
  event_id: "evt_01J...",
  event_type: "invoice.paid",
  version: 1,
  occurred_at: 1700000120,
  data: {
    invoice_id: invoice.invoice_id,
    status: "paid",
    is_test: invoice.is_test,
  },
});
```

## Quick Start (Server BFF & Webhook Endpoint)

Server signing keys (`pk_live_*`/`pk_test_*`, `rk_live_*`/`rk_test_*`, `sk_live_*`/`sk_test_*`) and webhook secrets (`whsec_*`) live strictly under `zustand-paymos/server`:

```ts
import {
  PaymosBffServerClient,
  createPaymosWebhookMiddleware,
  InMemoryWebhookReplayStore,
} from "zustand-paymos/server";

const paymos = new PaymosBffServerClient({
  apiKey: process.env.PAYMOS_PAYMENT_KEY!,
  apiSecret: process.env.PAYMOS_PAYMENT_SECRET!,
  defaultProjectId: process.env.PAYMOS_PROJECT_ID!,
});

// Unsigned system time check
const { server_time } = await paymos.getTime();

// Signed invoice creation (Production & Sandbox share https://api.paymos.io)
const created = await paymos.createInvoice({
  amount: "49.00",
  currency: "USD",
  external_order_id: "order-1042",
});

// Hardened webhook receiver (Node http & Web Fetch compatible)
export const paymosWebhook = createPaymosWebhookMiddleware({
  environment: "live",
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET!,
  secondaryWebhookSecret: process.env.PAYMOS_WEBHOOK_PREVIOUS_SECRET,
  replayStore: new InMemoryWebhookReplayStore({ maxEntries: 10_000 }),
  async onWebhookEvent(event, ctx) {
    // Persist settlement in your database, call ctx.commit() once durable,
    // and push sanitized snapshot to connected Zustand browser clients.
    ctx.commit();
  },
});
```

## About Paymos

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. It supports 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` across 13 mainnet deposit networks (11 withdrawal networks; `NEAR` and `SUI` are deposit-only) and 45 ISO 4217 fiat pricing currencies, with a standard 1.0% incoming processing fee (configurable 0–100% payer pass-through; reduced down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed subsidised network fee only).

### Documentation

- [Overview](https://paymos.io/docs/overview)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Server SDKs & HMAC Signing](https://paymos.io/docs/server-sdks)
- [Webhooks](https://paymos.io/docs/webhooks) & [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

## License

MIT © [Paymos Labs](https://github.com/Paymos-labs)
