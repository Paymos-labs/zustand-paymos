/**
 * Canonical Paymos Merchant API v1 domain catalog for `zustand-paymos`:
 * - Single shared API host (`https://api.paymos.io`) for Production & Sandbox
 * - 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2dp) strictly separated from gold-backed `XAUT` (6dp)
 * - 13 mainnet deposit networks vs 11 withdrawal & Payment Channel networks (`NEAR`/`SUI` deposit-only)
 * - Positive EVM & Tron (`728126428`) and signed negative non-EVM `chain_id` identifiers
 *   (`-239` TON, `-2` SOL, `-15` NEAR, `-21` SUI)
 * - 45 ISO 4217 fiat currencies with exact minor-unit decimals (`0`, `2`, `3`)
 * - 9 canonical lowercase wire invoice statuses with exact reorg rewind support
 *   (`confirming`/`underpaid_waiting` -> `awaiting_payment`) and strict terminal immutability
 * - 7 canonical withdrawal statuses, 2 refund modes, 18 canonical webhook event types
 * - Fixed-decimal monetary amount validation and exact integer-string `formatMinorAmount`
 *
 * 100% browser-safe and Node.js-safe (zero Node built-ins, zero Buffer/process).
 */

import {
  assertCheckoutUrl,
  isValidCheckoutUrl,
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_PAY_ORIGIN,
  validateCheckoutUrl,
  type CheckoutUrlFailureReason,
  type CheckoutUrlValidationResult,
} from "./checkoutUrl.js";
import { containsControlChar, containsLoneSurrogate } from "./redactor.js";

export {
  assertCheckoutUrl,
  isValidCheckoutUrl,
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_PAY_ORIGIN,
  validateCheckoutUrl,
  type CheckoutUrlFailureReason,
  type CheckoutUrlValidationResult,
};

export const PACKAGE_NAME = "zustand-paymos" as const;
export const PACKAGE_VERSION = "1.0.0" as const;

/** Canonical User-Agent header value (prefixed with `paymos-` per contract.json). */
export const PAYMOS_USER_AGENT = `paymos-zustand/${PACKAGE_VERSION}` as const;

/** Single shared Paymos Merchant API host for both Production and Sandbox. */
export const PAYMOS_API_BASE_URL = "https://api.paymos.io" as const;

/** Canonical Paymos Merchant Dashboard origin. */
export const PAYMOS_APP_ORIGIN = "https://app.paymos.io" as const;

/** Canonical Paymos RFC 9457 ProblemDetails `type` base URI. */
export const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#" as const;

/** Canonical unsigned public system-time endpoint path. */
export const PAYMOS_TIME_PATH = "/v1/time" as const;

/** Canonical HTTP Authorization scheme for signed Paymos Merchant API requests. */
export const PAYMOS_AUTH_SCHEME = "HMAC-SHA256" as const;

/** Canonical request Unix timestamp header for signed Paymos Merchant API requests. */
export const PAYMOS_REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;

/** Canonical webhook HMAC signature header (`t={unix},v1={64-lower-hex}[,v1=...]`). */
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;

/** Transport and webhook safety bounds. */
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const MAX_WEBHOOK_HEADER_BYTES = 4_096;
export const MAX_WEBHOOK_SIGNATURES = 16;
export const MAX_PAYLOAD_BYTES = 1_048_576; // 1 MiB
export const MAX_WEBHOOK_PAYLOAD_BYTES = MAX_PAYLOAD_BYTES;
export const MAX_ROTATION_SECRETS = 8;
export const MIN_UNIX_TIMESTAMP_SECONDS = 1;
export const MAX_UNIX_TIMESTAMP_SECONDS = 999_999_999_999; // max 12-digit Unix seconds

/**
 * Supported Paymos stablecoins (4 assets, 2 invoice decimal places).
 * Gold-backed `XAUT` is strictly separate in {@link PAYMOS_GOLD_BACKED_ASSETS}.
 */
export const PAYMOS_STABLECOINS = Object.freeze(["USDT", "USDC", "USD1", "DAI"] as const);

/** Supported Paymos gold-backed asset (1 asset, 6 invoice decimal places). */
export const PAYMOS_GOLD_BACKED_ASSETS = Object.freeze(["XAUT"] as const);

/**
 * All 5 accepted Paymos crypto settlement assets:
 * 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.
 */
export const PAYMOS_CRYPTO_ASSETS = Object.freeze([
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const);

/** Canonical invoice decimal precision per crypto asset (2dp stablecoins, 6dp gold-backed XAUT). */
export const PAYMOS_ASSET_DECIMALS = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
} as const);

/** All 13 mainnet networks supported for invoice deposits (`NEAR` and `SUI` are deposit-only). */
export const PAYMOS_DEPOSIT_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
] as const);

/**
 * All 11 mainnet networks supported for withdrawals and Payment Channels.
 * Deposit-only networks (`NEAR`, `SUI`) are excluded.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const);

/** Alias of the 11 canonical mainnet Payment Channel networks (`NEAR` and `SUI` excluded). */
export const PAYMOS_PAYMENT_CHANNEL_NETWORKS = PAYMOS_WITHDRAWAL_NETWORKS;

/** Mainnet networks accepted for invoice deposits only. */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = Object.freeze(["NEAR", "SUI"] as const);

/**
 * Signed negative `chain_id` identifiers used by Paymos for non-EVM networks
 * (Tron mainnet `TRC20` uses positive `728126428`).
 */
export const PAYMOS_NON_EVM_CHAIN_IDS = Object.freeze({
  TON: -239,
  SOL: -2,
  NEAR: -15,
  SUI: -21,
} as const);

/** Canonical `chain_id` map across all 13 Paymos deposit networks. */
export const PAYMOS_NETWORK_CHAIN_IDS = Object.freeze({
  ERC20: 1,
  OPTIMISM: 10,
  BEP20: 56,
  POLYGON: 137,
  BASE: 8453,
  PLASMA: 9745,
  ARBITRUM: 42161,
  AVAX: 43114,
  TRC20: 728126428,
  ...PAYMOS_NON_EVM_CHAIN_IDS,
} as const);

/** Human-readable labels for the 13 canonical mainnet networks. */
export const PAYMOS_NETWORK_DISPLAY_NAMES = Object.freeze({
  TRC20: "Tron (TRC20)",
  ERC20: "Ethereum (ERC20)",
  BEP20: "BNB Smart Chain (BEP20)",
  POLYGON: "Polygon",
  ARBITRUM: "Arbitrum",
  OPTIMISM: "Optimism",
  BASE: "Base",
  TON: "TON",
  AVAX: "Avalanche",
  SOL: "Solana",
  NEAR: "NEAR",
  SUI: "Sui",
  PLASMA: "Plasma",
} as const);

/** Exact mainnet deposit network matrix per crypto settlement asset. */
export const PAYMOS_ASSET_DEPOSIT_NETWORKS: Readonly<
  Record<PaymosCryptoAsset, readonly PaymosDepositNetwork[]>
> = Object.freeze({
  USDT: Object.freeze([
    "TRC20",
    "BEP20",
    "ERC20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "PLASMA",
  ] as const),
  USDC: Object.freeze([
    "ERC20",
    "BASE",
    "ARBITRUM",
    "OPTIMISM",
    "POLYGON",
    "BEP20",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
  ] as const),
  USD1: Object.freeze(["ERC20", "SOL"] as const),
  DAI: Object.freeze(["ERC20"] as const),
  XAUT: Object.freeze(["ERC20"] as const),
});

/** Exact mainnet withdrawal network matrix per crypto settlement asset (NEAR/SUI excluded). */
export const PAYMOS_ASSET_WITHDRAWAL_NETWORKS: Readonly<
  Record<PaymosCryptoAsset, readonly PaymosWithdrawalNetwork[]>
> = Object.freeze({
  USDT: Object.freeze([
    "TRC20",
    "BEP20",
    "ERC20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
  ] as const),
  USDC: Object.freeze([
    "ERC20",
    "BASE",
    "ARBITRUM",
    "OPTIMISM",
    "POLYGON",
    "BEP20",
    "AVAX",
    "SOL",
  ] as const),
  USD1: Object.freeze(["ERC20", "SOL"] as const),
  DAI: Object.freeze(["ERC20"] as const),
  XAUT: Object.freeze(["ERC20"] as const),
});

/**
 * Exact 45 ISO 4217 fiat currencies supported for Paymos invoice pricing,
 * mapped to exact minor-unit decimals (4 zero-decimal, 2 three-decimal, 39 two-decimal).
 */
export const PAYMOS_FIAT_MINOR_UNITS = Object.freeze({
  // Zero-decimal fiat currencies (4)
  JPY: 0,
  KRW: 0,
  VND: 0,
  CLP: 0,
  // Three-decimal fiat currencies (2)
  BHD: 3,
  KWD: 3,
  // Two-decimal fiat currencies (39)
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BMD: 2,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
} as const);

/** All 45 supported ISO 4217 fiat currency codes. */
export const PAYMOS_FIAT_CURRENCIES: readonly PaymosFiatCurrency[] = Object.freeze(
  Object.keys(PAYMOS_FIAT_MINOR_UNITS) as PaymosFiatCurrency[],
);

/** Zero-decimal ISO 4217 fiat currencies (4). */
export const PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES = Object.freeze([
  "JPY",
  "KRW",
  "VND",
  "CLP",
] as const);

/** Three-decimal ISO 4217 fiat currencies (2). */
export const PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES = Object.freeze(["BHD", "KWD"] as const);

/** All 50 supported Paymos invoice pricing currencies (5 crypto assets + 45 ISO 4217 fiats). */
export const PAYMOS_CURRENCIES = Object.freeze([
  ...PAYMOS_CRYPTO_ASSETS,
  ...PAYMOS_FIAT_CURRENCIES,
] as const);

/** Combined minor-unit decimal map for all 50 supported Paymos currencies. */
export const PAYMOS_CURRENCY_DECIMALS = Object.freeze({
  ...PAYMOS_ASSET_DECIMALS,
  ...PAYMOS_FIAT_MINOR_UNITS,
} as const);

/** Exact 9 canonical Paymos wire invoice statuses. */
export const PAYMOS_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Terminal invoice statuses (5) that MUST NEVER transition to another status. */
export const PAYMOS_TERMINAL_INVOICE_STATUSES = Object.freeze([
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Settled terminal invoice statuses (2). */
export const PAYMOS_SETTLED_INVOICE_STATUSES = Object.freeze(["paid", "paid_over"] as const);

/** Non-terminal (open) invoice statuses (4). */
export const PAYMOS_OPEN_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
] as const);

/** Canonical Paymos withdrawal statuses (7). */
export const PAYMOS_WITHDRAWAL_STATUSES = Object.freeze([
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const);

/** Canonical Paymos refund modes (2). */
export const PAYMOS_REFUND_MODES = Object.freeze(["full", "overpayment"] as const);

/** Fields explicitly rejected on `POST /v1/refunds` (refund amounts and routing are server-calculated). */
export const PAYMOS_REFUND_FORBIDDEN_FIELDS = Object.freeze([
  "amount",
  "currency",
  "network",
  "destination_address",
  "address",
  "parts",
] as const);

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = Object.freeze([
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
] as const);

/** Withdrawal webhook event types (6 — also emitted for invoice refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = Object.freeze([
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
] as const);

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = Object.freeze([
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const);

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = Object.freeze([
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
] as const);

/** Canonical Paymos HTTP status-to-error category mapping from `contract.json`. */
export const PAYMOS_HTTP_ERROR_CATEGORIES = Object.freeze({
  400: "validation",
  401: "authentication",
  403: "permission",
  404: "not_found",
  409: "conflict",
  410: "gone",
  429: "rate_limit",
  500: "server",
  503: "unavailable",
} as const);

/** Frozen canonical Paymos product and protocol metadata catalog. */
export const PAYMOS_CATALOG = Object.freeze({
  model: "custodial" as const,
  apiBaseUrl: PAYMOS_API_BASE_URL,
  checkoutOrigins: Object.freeze([PAYMOS_CHECKOUT_ORIGIN, PAYMOS_PAY_ORIGIN] as const),
  appOrigin: PAYMOS_APP_ORIGIN,
  authScheme: PAYMOS_AUTH_SCHEME,
  requestTimestampHeader: PAYMOS_REQUEST_TIMESTAMP_HEADER,
  webhookSignatureHeader: PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  problemTypeBase: PAYMOS_PROBLEM_TYPE_BASE,
  fees: Object.freeze({
    incomingStandardPercent: "1.0%" as const,
    incomingHighVolumeFloorPercent: "0.3%" as const,
    payerPassThroughRange: "0-100%" as const,
    withdrawalPaymosCommission:
      "0% Paymos withdrawal commission (disclosed subsidised network fee only)" as const,
  }),
  onboarding:
    "Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up." as const,
  assetsSummary: "4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT" as const,
  stablecoins: PAYMOS_STABLECOINS,
  goldBackedAssets: PAYMOS_GOLD_BACKED_ASSETS,
  cryptoAssets: PAYMOS_CRYPTO_ASSETS,
  assetDecimals: PAYMOS_ASSET_DECIMALS,
  depositNetworks: PAYMOS_DEPOSIT_NETWORKS,
  withdrawalNetworks: PAYMOS_WITHDRAWAL_NETWORKS,
  paymentChannelNetworks: PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  depositOnlyNetworks: PAYMOS_DEPOSIT_ONLY_NETWORKS,
  assetDepositNetworks: PAYMOS_ASSET_DEPOSIT_NETWORKS,
  assetWithdrawalNetworks: PAYMOS_ASSET_WITHDRAWAL_NETWORKS,
  nonEvmChainIds: PAYMOS_NON_EVM_CHAIN_IDS,
  networkChainIds: PAYMOS_NETWORK_CHAIN_IDS,
  fiatCurrencies: PAYMOS_FIAT_CURRENCIES,
  fiatMinorUnits: PAYMOS_FIAT_MINOR_UNITS,
  zeroDecimalFiatCurrencies: PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES,
  threeDecimalFiatCurrencies: PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES,
  currencies: PAYMOS_CURRENCIES,
  currencyDecimals: PAYMOS_CURRENCY_DECIMALS,
  invoiceStatuses: PAYMOS_INVOICE_STATUSES,
  terminalInvoiceStatuses: PAYMOS_TERMINAL_INVOICE_STATUSES,
  settledInvoiceStatuses: PAYMOS_SETTLED_INVOICE_STATUSES,
  openInvoiceStatuses: PAYMOS_OPEN_INVOICE_STATUSES,
  withdrawalStatuses: PAYMOS_WITHDRAWAL_STATUSES,
  refundModes: PAYMOS_REFUND_MODES,
  webhookEvents: PAYMOS_WEBHOOK_EVENTS,
  invoiceWebhookEvents: PAYMOS_INVOICE_WEBHOOK_EVENTS,
  withdrawalWebhookEvents: PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  paymentChannelWebhookEvents: PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
  httpErrorCategories: PAYMOS_HTTP_ERROR_CATEGORIES,
  docs: Object.freeze({
    homepage: "https://paymos.io" as const,
    pricing: "https://paymos.io/pricing" as const,
    overview: "https://paymos.io/docs/overview" as const,
    serverSdks: "https://paymos.io/docs/server-sdks" as const,
    supportedCurrencies: "https://paymos.io/docs/supported-currencies" as const,
    webhooks: "https://paymos.io/docs/webhooks" as const,
    webhookVerify: "https://paymos.io/docs/webhooks/verify" as const,
    testing: "https://paymos.io/docs/testing" as const,
    errorCodes: "https://paymos.io/docs/errors/codes" as const,
  }),
});

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosCryptoAsset = (typeof PAYMOS_CRYPTO_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosPaymentChannelNetwork = PaymosWithdrawalNetwork;
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosFiatCurrency = keyof typeof PAYMOS_FIAT_MINOR_UNITS;
export type PaymosCurrency = PaymosCryptoAsset | PaymosFiatCurrency;
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number];
export type PaymosTerminalInvoiceStatus = (typeof PAYMOS_TERMINAL_INVOICE_STATUSES)[number];
export type PaymosSettledInvoiceStatus = (typeof PAYMOS_SETTLED_INVOICE_STATUSES)[number];
export type PaymosOpenInvoiceStatus = (typeof PAYMOS_OPEN_INVOICE_STATUSES)[number];
export type PaymosWithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number];
export type PaymosRefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type PaymosInvoiceWebhookEventType = (typeof PAYMOS_INVOICE_WEBHOOK_EVENTS)[number];
export type PaymosWithdrawalWebhookEventType = (typeof PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS)[number];
export type PaymosPaymentChannelWebhookEventType =
  (typeof PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS)[number];
export type PaymosKnownWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENTS)[number];
export type PaymosWebhookEventType = PaymosKnownWebhookEventType | (string & {});
export type PaymosHttpErrorCategory =
  (typeof PAYMOS_HTTP_ERROR_CATEGORIES)[keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];

const STABLECOIN_SET: ReadonlySet<string> = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET: ReadonlySet<string> = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_STATUSES);
const TERMINAL_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_TERMINAL_INVOICE_STATUSES);
const SETTLED_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_SETTLED_INVOICE_STATUSES);
const WITHDRAWAL_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_STATUSES);
const REFUND_MODE_SET: ReadonlySet<string> = new Set(PAYMOS_REFUND_MODES);
const WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_WEBHOOK_EVENTS);
const INVOICE_WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_WEBHOOK_EVENTS);
const NON_EVM_CHAIN_ID_SET: ReadonlySet<number> = new Set(Object.values(PAYMOS_NON_EVM_CHAIN_IDS));

export function isPaymosStablecoin(value: unknown): value is PaymosStablecoin {
  return typeof value === "string" && STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value: unknown): value is PaymosGoldBackedAsset {
  return typeof value === "string" && GOLD_BACKED_SET.has(value);
}

export function isPaymosCryptoAsset(value: unknown): value is PaymosCryptoAsset {
  return typeof value === "string" && CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value: unknown): value is PaymosFiatCurrency {
  return typeof value === "string" && FIAT_CURRENCY_SET.has(value);
}

export function isPaymosCurrency(value: unknown): value is PaymosCurrency {
  return typeof value === "string" && CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value: unknown): value is PaymosDepositNetwork {
  return typeof value === "string" && DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value: unknown): value is PaymosWithdrawalNetwork {
  return typeof value === "string" && WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosPaymentChannelNetwork(
  value: unknown,
): value is PaymosPaymentChannelNetwork {
  return isPaymosWithdrawalNetwork(value);
}

export function isPaymosDepositOnlyNetwork(value: unknown): value is PaymosDepositOnlyNetwork {
  return typeof value === "string" && DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value: unknown): value is PaymosInvoiceStatus {
  return typeof value === "string" && INVOICE_STATUS_SET.has(value);
}

export function isPaymosTerminalInvoiceStatus(
  value: unknown,
): value is PaymosTerminalInvoiceStatus {
  return typeof value === "string" && TERMINAL_INVOICE_STATUS_SET.has(value);
}

export function isPaymosSettledInvoiceStatus(
  value: unknown,
): value is PaymosSettledInvoiceStatus {
  return typeof value === "string" && SETTLED_INVOICE_STATUS_SET.has(value);
}

export function isPaymosWithdrawalStatus(value: unknown): value is PaymosWithdrawalStatus {
  return typeof value === "string" && WITHDRAWAL_STATUS_SET.has(value);
}

export function isPaymosRefundMode(value: unknown): value is PaymosRefundMode {
  return typeof value === "string" && REFUND_MODE_SET.has(value);
}

export function isPaymosWebhookEventType(value: unknown): value is PaymosKnownWebhookEventType {
  return typeof value === "string" && WEBHOOK_EVENT_SET.has(value);
}

export function isPaymosInvoiceWebhookEventType(
  value: unknown,
): value is PaymosInvoiceWebhookEventType {
  return typeof value === "string" && INVOICE_WEBHOOK_EVENT_SET.has(value);
}

/**
 * Validates a Paymos `chain_id` integer: accepts positive safe EVM & Tron (`728126428`) chain IDs
 * AND Paymos's signed negative mainnet non-EVM chain IDs (`-239` TON, `-2` SOL, `-15` NEAR, `-21` SUI).
 */
export function isValidPaymosChainId(value: unknown): value is number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) return false;
  if (value > 0) return true;
  return NON_EVM_CHAIN_ID_SET.has(value);
}

/**
 * Returns compatible mainnet networks for a given crypto asset, or an empty array for fiat currencies.
 */
export function getCompatibleNetworksForAsset(
  currency: string,
  kind: "deposit" | "withdrawal" = "deposit",
): readonly PaymosDepositNetwork[] {
  if (!isPaymosCryptoAsset(currency)) {
    return Object.freeze([]);
  }
  return kind === "withdrawal"
    ? PAYMOS_ASSET_WITHDRAWAL_NETWORKS[currency]
    : PAYMOS_ASSET_DEPOSIT_NETWORKS[currency];
}

export function isAssetCompatibleWithNetwork(
  currency: string,
  network: string,
  kind: "deposit" | "withdrawal" = "deposit",
): boolean {
  if (!isPaymosCryptoAsset(currency)) return false;
  return getCompatibleNetworksForAsset(currency, kind).includes(network as PaymosDepositNetwork);
}

/** Classifies a Paymos invoice status as `"open"`, `"settled"`, `"failed"`, or `"unknown"`. */
export function getInvoiceStatusCategory(
  status: string,
): "open" | "settled" | "failed" | "unknown" {
  if (!isPaymosInvoiceStatus(status)) return "unknown";
  if (isPaymosSettledInvoiceStatus(status)) return "settled";
  if (isPaymosTerminalInvoiceStatus(status)) return "failed";
  return "open";
}

/**
 * Reports whether an invoice transition is a legitimate blockchain reorg rewind:
 * `confirming -> awaiting_payment` or `underpaid_waiting -> awaiting_payment`.
 */
export function isReorgRewindTransition(
  current: PaymosInvoiceStatus,
  next: PaymosInvoiceStatus,
): boolean {
  return (
    (current === "confirming" || current === "underpaid_waiting") && next === "awaiting_payment"
  );
}

/**
 * Enforces canonical Paymos 9-state invoice transitions:
 * - Terminal states (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) NEVER transition to another state.
 * - Open states may advance to any terminal state.
 * - `awaiting_client` may advance to `awaiting_payment`, `confirming`, or `underpaid_waiting`.
 * - Once past `awaiting_client`, invoices NEVER regress back to `awaiting_client`.
 * - Reorg rewinds `confirming -> awaiting_payment` and `underpaid_waiting -> awaiting_payment`
 *   are explicitly permitted when unconfirmed transfers are reorganized off-chain.
 */
export function canTransitionInvoiceStatus(
  current: PaymosInvoiceStatus,
  next: PaymosInvoiceStatus,
): boolean {
  if (!isPaymosInvoiceStatus(current) || !isPaymosInvoiceStatus(next)) {
    return false;
  }
  if (current === next) return true;
  if (isPaymosTerminalInvoiceStatus(current)) return false;
  if (isPaymosTerminalInvoiceStatus(next)) return true;
  if (next === "awaiting_client") return false;
  return true;
}

/**
 * Returns the canonical invoice decimal precision for any supported Paymos currency:
 * - `0` for `JPY`, `KRW`, `VND`, `CLP`
 * - `3` for `BHD`, `KWD`
 * - `2` for the remaining 39 ISO 4217 fiats and all 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
 * - `6` for gold-backed `XAUT`
 */
export function getPaymosCurrencyDecimals(currency: unknown): 0 | 2 | 3 | 6 | undefined {
  if (typeof currency !== "string") return undefined;
  const trimmed = currency.trim();
  if (!/^[A-Za-z0-9]{3,5}$/.test(trimmed)) return undefined;
  const normalized = trimmed.toUpperCase();
  if (!isPaymosCurrency(normalized)) return undefined;
  return PAYMOS_CURRENCY_DECIMALS[normalized];
}

export function getPaymosHttpErrorCategory(status: number): PaymosHttpErrorCategory | undefined {
  if (Object.prototype.hasOwnProperty.call(PAYMOS_HTTP_ERROR_CATEGORIES, status)) {
    return PAYMOS_HTTP_ERROR_CATEGORIES[status as keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];
  }
  return undefined;
}

const CANONICAL_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.(\d{1,18}))?$/;
const CANONICAL_MINOR_INTEGER_RE = /^(?:0|[1-9]\d{0,25})$/;

export type DecimalAmountValidationResult =
  | {
      readonly valid: true;
      readonly amount: string;
      readonly currency: PaymosCurrency;
      readonly maxDecimals: 0 | 2 | 3 | 6;
    }
  | {
      readonly valid: false;
      readonly message: string;
    };

/**
 * Non-throwing fixed-decimal monetary amount validator (NEVER accepts floats)
 * enforcing exact Paymos currency minor units (4 stablecoins 2dp, gold-backed XAUT 6dp,
 * 45 ISO 4217 fiats 0/2/3 dp).
 */
export function parseDecimalAmount(
  rawAmount: unknown,
  currency: unknown,
): DecimalAmountValidationResult {
  if (typeof currency !== "string" || !isPaymosCurrency(currency)) {
    return Object.freeze({ valid: false, message: "Unsupported Paymos currency." });
  }
  const maxDecimals = PAYMOS_CURRENCY_DECIMALS[currency];
  if (
    typeof rawAmount !== "string" ||
    containsControlChar(rawAmount) ||
    containsLoneSurrogate(rawAmount)
  ) {
    return Object.freeze({
      valid: false,
      message: "amount must be a canonical positive decimal string (never float).",
    });
  }
  const trimmed = rawAmount.trim();
  if (trimmed !== rawAmount) {
    return Object.freeze({
      valid: false,
      message: "amount must not contain leading or trailing whitespace.",
    });
  }
  const match = CANONICAL_DECIMAL_RE.exec(trimmed);
  if (!match || !/[1-9]/.test(trimmed)) {
    return Object.freeze({
      valid: false,
      message:
        'amount must be a canonical positive decimal string without leading zeros (for example "10.50").',
    });
  }
  const fraction = match[1] ?? "";
  if (fraction.length > maxDecimals) {
    return Object.freeze({
      valid: false,
      message: `Currency ${currency} allows at most ${maxDecimals} decimal places.`,
    });
  }
  return Object.freeze({
    valid: true,
    amount: trimmed,
    currency,
    maxDecimals,
  });
}

export function validateDecimalAmount(rawAmount: unknown, currency: string): string {
  const parsed = parseDecimalAmount(rawAmount, currency);
  if (!parsed.valid) {
    throw new RangeError(parsed.message);
  }
  return parsed.amount;
}

/**
 * Formats an exact non-negative integer minor-unit amount (`bigint`, safe integer `number`,
 * or canonical integer string) into a fixed-decimal Paymos wire amount string using exact
 * integer string arithmetic (ZERO floating-point math).
 */
export function formatMinorAmount(
  minorUnits: bigint | number | string,
  currency: string,
): string {
  if (typeof currency !== "string" || !isPaymosCurrency(currency)) {
    throw new RangeError(
      "currency must be an exact uppercase supported Paymos currency (4 stablecoins, gold-backed XAUT, or 45 ISO 4217 fiats).",
    );
  }
  let digits: string;
  if (typeof minorUnits === "bigint") {
    if (minorUnits < 0n) {
      throw new RangeError("minorUnits must be a non-negative integer.");
    }
    digits = minorUnits.toString(10);
  } else if (typeof minorUnits === "number") {
    if (!Number.isSafeInteger(minorUnits) || minorUnits < 0) {
      throw new RangeError(
        "minorUnits number must be a non-negative safe integer (never a float).",
      );
    }
    digits = String(minorUnits);
  } else if (typeof minorUnits === "string") {
    if (
      containsControlChar(minorUnits) ||
      containsLoneSurrogate(minorUnits) ||
      !CANONICAL_MINOR_INTEGER_RE.test(minorUnits)
    ) {
      throw new RangeError(
        "minorUnits string must be a canonical non-negative base-10 integer without whitespace or leading zeros.",
      );
    }
    digits = minorUnits;
  } else {
    throw new RangeError(
      "minorUnits must be a bigint, non-negative safe integer, or integer string.",
    );
  }

  if (digits.length > 26) {
    throw new RangeError("minorUnits exceeds maximum supported digit length.");
  }

  const decimals = PAYMOS_CURRENCY_DECIMALS[currency];
  if (decimals === 0) {
    return digits;
  }
  const padded = digits.length <= decimals ? digits.padStart(decimals + 1, "0") : digits;
  const splitIdx = padded.length - decimals;
  return `${padded.slice(0, splitIdx)}.${padded.slice(splitIdx)}`;
}
