# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Architecture

`zustand-paymos` has zero third-party runtime dependencies and enforces strict fail-closed boundaries across its browser entrypoint (`zustand-paymos`) and server entrypoint (`zustand-paymos/server`):

- **100% browser-safe default entrypoint:** `zustand-paymos` contains zero `node:*`, `Buffer`, or `process` imports and refuses Paymos API keys, signing secrets, or webhook secrets inside browser slice options or persisted browser storage. Browser invoice actions (`createInvoice`, `refreshInvoice`, `cancelInvoice`) default to same-origin BFF calls (`credentials: "same-origin"`), enforce a `1 MiB` response cap, disable redirects (`redirect: "manual"`), and reject direct calls to `api.paymos.io`, `checkout.paymos.io`, `pay.paymos.io`, or `app.paymos.io`.
- **Automatic Zustand state & storage redaction:** `paymosRedactingMiddleware` scrubs Paymos credentials (`pk_*`, `rk_*`, `sk_*`, `rs_*`, `whsec_*`), `Authorization` / `HMAC-SHA256` tokens, `X-Webhook-Signature` values, URL userinfo, and ECMA-48 ANSI/VT500 bypasses across `set`, `setState`, and `subscribe` payloads in guaranteed linear `O(N)` time. `createPaymosSafeStorage` prevents raw secrets from reaching `localStorage`/`sessionStorage`, scrubs strings on `setItem` and `getItem`, rejects prototype-polluting keys (`__proto__`, `constructor`, `prototype`), and rejects circular or oversized (`> 1 MiB`) snapshots cleanly.
- **Environment-isolated monotonic invoice state:** `createPaymosInvoiceSlice` keys invoices strictly by `<live|test>:<invoice_id>` so sandbox and live invoices never collide, enforces Paymos's 9-state `InvoiceStatus` lifecycle including exact reorg rewinds (`confirming` / `underpaid_waiting` -> `awaiting_payment`), rejects stale open events (`occurred_at < last_occurred_at`), preserves `expired`/`underpaid` with write-once `paid_late_at >= expires_at` on `invoice.paid_late`, separates fiat order amounts from crypto payment amounts, rejects JS floats on monetary fields, and enforces the strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` bound to `invoice_id`).
- **Server-only HMAC-SHA256 signing & BFF client (`zustand-paymos/server`):** `PaymosMerchantSigner` and `PaymosBffServerClient` lock upstream API calls to `https://api.paymos.io` by default (loopback HTTP requires strict boolean `allowLoopbackHttp: true`), reject `rs_*` and `wgt_*` as API keys/secrets, reject `;` / `%3B` matrix parameters in request paths, sign empty bodies with `""`, and enforce exact Payment (`pk_*`) vs Payout (`rk_*`) route scopes.
- **Constant-time dual-secret webhook verification & bounded replay guard:** `verifyPaymosWebhook` and `createPaymosWebhookMiddleware` enforce strict HTTP framing precedence (`405` + `Allow: POST` before body read -> streaming `413` `<= 1 MiB` -> `415` single `"identity"` `Content-Encoding` & strict UTF-8 JSON -> `400` header/envelope/domain checks -> `401` constant-work `crypto.timingSafeEqual` -> `403` `is_test` environment isolation -> `409` bounded `O(1)` TTL replay store with 128-bit lease ownership tokens) and emit canonical RFC 9457 `application/problem+json` errors (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** rather than opening public GitHub issues. Include reproduction steps, affected version, and impact details.

For official Paymos integration documentation, see [https://paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify) and [https://paymos.io/docs/overview](https://paymos.io/docs/overview).
