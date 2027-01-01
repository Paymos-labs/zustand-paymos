# Changelog

All notable changes to `zustand-paymos` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added

- Default browser-safe entrypoint (`zustand-paymos`) with zero runtime dependencies and structural TypeScript compatibility with Zustand `^4.5.0 || ^5.0.0`:
  - `createPaymosInvoiceSlice` for environment-partitioned (`<live|test>:<invoice_id>`) Paymos invoice management, 9-state monotonic reconciliation with reorg rewinds and `invoice.paid_late` preservation, client-side validation for 45 ISO 4217 fiats, 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2dp), gold-backed `XAUT` (6dp), 13 deposit networks with signed `chain_id`, and safe same-origin BFF actions (`createInvoice`, `refreshInvoice`, `cancelInvoice`, `applyWebhookSnapshot`, `selectInvoice`, `clearError`, `reset`).
  - `paymosRedactingMiddleware` (`StateCreator` middleware) automatically scrubbing Paymos credentials, auth headers, webhook signatures, URL userinfo, and ANSI/VT500 bypasses across `set`, `setState`, and `subscribe`.
  - `createPaymosSafeStorage` and `createPaymosPersistStorage` for `zustand/middleware` `persist`, refusing to persist raw secrets, scrubbing strings on `setItem`/`getItem`, guarding prototype pollution (`__proto__`, `constructor`, `prototype`), and rejecting circular or oversized snapshots cleanly.
  - Strictly `O(N)` browser-safe secret redactor (`redactSecrets`, `sanitizeForDisplay`, `redactAndTruncate`, `maskKey`, `scrubControlChars`).
- Server-only entrypoint (`zustand-paymos/server`) using only `node:crypto`:
  - `PaymosMerchantSigner` passing all 20/20 Paymos SDK conformance vectors (`contract.json`).
  - `PaymosBffServerClient` covering canonical Merchant API v1 routes (`/v1/time`, `/v1/balances`, `/v1/invoices`, `/v1/withdrawals`, `/v1/refunds`, `/v1/payment-channels`, `/v1/payment-channel-deposits`, and `/v1/sandbox/...` simulation endpoints).
  - `verifyPaymosWebhook`, `createPaymosWebhookMiddleware`, and bounded `O(1)` TTL `InMemoryWebhookReplayStore` with 128-bit lease ownership tokens and RFC 9457 `ProblemDetails` responses.
