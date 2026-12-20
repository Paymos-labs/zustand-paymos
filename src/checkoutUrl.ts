/**
 * Strict SSRF-safe Paymos Hosted Checkout URL validator bound to `invoice_id`.
 *
 * Allows ONLY canonical Paymos checkout origins and paths:
 * - `https://checkout.paymos.io/invoice/{invoice_id}`
 * - `https://pay.paymos.io/i/{invoice_id}`
 *
 * Rejects non-HTTPS schemes, userinfo, explicit ports, trailing dots,
 * query strings, fragments, percent encoding, backslashes, traversal,
 * control characters, non-allowlisted hosts, and invoice ID mismatches.
 */

import { containsAnchoredSecretPrefix, isWellFormedUtf8String } from "./redactor.js";

/** Canonical Paymos Hosted Checkout origin (`https://checkout.paymos.io/invoice/{id}`). */
export const PAYMOS_CHECKOUT_ORIGIN = "https://checkout.paymos.io" as const;

/** Canonical Paymos short Hosted Checkout origin (`https://pay.paymos.io/i/{id}`). */
export const PAYMOS_PAY_ORIGIN = "https://pay.paymos.io" as const;

const MAX_CHECKOUT_URL_LENGTH = 2_048;
const NON_PRINTABLE_OR_WHITESPACE_RE = /[^\x21-\x7e]/;
const CHECKOUT_INVOICE_SEGMENT_RE = /^inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const STRICT_CHECKOUT_URL_RE =
  /^https:\/\/(?:(checkout\.paymos\.io)\/(invoice)|(pay\.paymos\.io)\/(i))\/(inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123})$/;

export type CheckoutUrlFailureReason =
  | "empty_url"
  | "url_too_long"
  | "invalid_characters"
  | "invalid_scheme"
  | "forbidden_backslash"
  | "forbidden_query"
  | "forbidden_fragment"
  | "forbidden_percent_encoding"
  | "forbidden_traversal"
  | "forbidden_userinfo"
  | "forbidden_port"
  | "forbidden_trailing_dot"
  | "unknown_host"
  | "invalid_path"
  | "invalid_invoice_id"
  | "invoice_id_mismatch"
  | "malformed_url";

export type CheckoutUrlValidationResult =
  | {
      readonly valid: true;
      readonly url: string;
      readonly origin: typeof PAYMOS_CHECKOUT_ORIGIN | typeof PAYMOS_PAY_ORIGIN;
      readonly host: "checkout.paymos.io" | "pay.paymos.io";
      readonly pathPrefix: "/invoice/" | "/i/";
      readonly kind: "canonical" | "short";
      readonly invoiceId: string;
      readonly canonicalUrl: string;
    }
  | {
      readonly valid: false;
      readonly reason: CheckoutUrlFailureReason;
      readonly message: string;
    };

/**
 * Strictly validates a Paymos Hosted Checkout URL against the canonical allowlist:
 * - `https://checkout.paymos.io/invoice/{id}`
 * - `https://pay.paymos.io/i/{id}`
 *
 * When `expectedInvoiceId` is provided, enforces exact binding to `expectedInvoiceId`.
 */
export function validateCheckoutUrl(
  rawUrl: unknown,
  expectedInvoiceId?: string,
): CheckoutUrlValidationResult {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return Object.freeze({
      valid: false,
      reason: "empty_url",
      message: "Hosted Checkout URL must be a non-empty string.",
    });
  }
  if (rawUrl.length > MAX_CHECKOUT_URL_LENGTH) {
    return Object.freeze({
      valid: false,
      reason: "url_too_long",
      message: "Hosted Checkout URL exceeds maximum allowed length (2048 characters).",
    });
  }
  if (!isWellFormedUtf8String(rawUrl) || NON_PRINTABLE_OR_WHITESPACE_RE.test(rawUrl)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_characters",
      message:
        "Hosted Checkout URL must contain printable ASCII without whitespace or control characters.",
    });
  }
  if (!rawUrl.startsWith("https://")) {
    return Object.freeze({
      valid: false,
      reason: "invalid_scheme",
      message: 'Hosted Checkout URL must start with lowercase "https://".',
    });
  }
  if (rawUrl.includes("\\")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_backslash",
      message: "Hosted Checkout URL must not contain backslashes.",
    });
  }
  if (rawUrl.includes("?")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_query",
      message: 'Hosted Checkout URL must not contain a query string ("?").',
    });
  }
  if (rawUrl.includes("#")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_fragment",
      message: 'Hosted Checkout URL must not contain a fragment ("#").',
    });
  }
  if (rawUrl.includes("%")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_percent_encoding",
      message: 'Hosted Checkout URL must not contain percent-encoded characters ("%").',
    });
  }
  if (rawUrl.includes("..")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_traversal",
      message: 'Hosted Checkout URL must not contain path traversal ("..").',
    });
  }

  const afterScheme = rawUrl.slice("https://".length);
  const slashIdx = afterScheme.indexOf("/");
  if (slashIdx <= 0) {
    return Object.freeze({
      valid: false,
      reason: "invalid_path",
      message: "Hosted Checkout URL must include an allowed path (/invoice/{id} or /i/{id}).",
    });
  }

  const authority = afterScheme.slice(0, slashIdx);
  if (authority.includes("@")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_userinfo",
      message: 'Hosted Checkout URL must not include userinfo ("@").',
    });
  }
  if (authority.includes(":")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_port",
      message: 'Hosted Checkout URL must not specify an explicit port (including ":443").',
    });
  }
  if (authority.endsWith(".")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_trailing_dot",
      message: 'Hosted Checkout URL hostname must not end with a trailing dot (".").',
    });
  }
  if (authority !== "checkout.paymos.io" && authority !== "pay.paymos.io") {
    return Object.freeze({
      valid: false,
      reason: "unknown_host",
      message:
        "Hosted Checkout URL host is not allowlisted. Allowed hosts are checkout.paymos.io and pay.paymos.io.",
    });
  }

  const match = STRICT_CHECKOUT_URL_RE.exec(rawUrl);
  if (!match) {
    return Object.freeze({
      valid: false,
      reason: "invalid_path",
      message:
        "Hosted Checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.",
    });
  }

  const host = (match[1] ?? match[3]) as "checkout.paymos.io" | "pay.paymos.io";
  const pathPrefix = match[2] ? "/invoice/" : "/i/";
  const invoiceId = match[5]!;

  if (!CHECKOUT_INVOICE_SEGMENT_RE.test(invoiceId) || containsAnchoredSecretPrefix(invoiceId)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_invoice_id",
      message: "Hosted Checkout URL invoice identifier is invalid.",
    });
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return Object.freeze({
      valid: false,
      reason: "malformed_url",
      message: "Hosted Checkout URL could not be parsed.",
    });
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== host ||
    parsed.port !== "" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    parsed.pathname !== `${pathPrefix}${invoiceId}` ||
    parsed.href !== rawUrl
  ) {
    return Object.freeze({
      valid: false,
      reason: "malformed_url",
      message: "Hosted Checkout URL did not survive strict canonical URL normalization.",
    });
  }

  if (expectedInvoiceId !== undefined && invoiceId !== expectedInvoiceId) {
    return Object.freeze({
      valid: false,
      reason: "invoice_id_mismatch",
      message: "Hosted Checkout URL invoice identifier does not match the invoice_id.",
    });
  }

  const origin = host === "checkout.paymos.io" ? PAYMOS_CHECKOUT_ORIGIN : PAYMOS_PAY_ORIGIN;
  return Object.freeze({
    valid: true,
    url: rawUrl,
    origin,
    host,
    pathPrefix,
    kind: host === "checkout.paymos.io" ? "canonical" : "short",
    invoiceId,
    canonicalUrl: `${PAYMOS_CHECKOUT_ORIGIN}/invoice/${invoiceId}`,
  });
}

export function isValidCheckoutUrl(rawUrl: unknown, expectedInvoiceId?: string): rawUrl is string {
  return validateCheckoutUrl(rawUrl, expectedInvoiceId).valid;
}

export function assertCheckoutUrl(
  rawUrl: unknown,
  expectedInvoiceId?: string,
): Extract<CheckoutUrlValidationResult, { valid: true }> {
  const result = validateCheckoutUrl(rawUrl, expectedInvoiceId);
  if (!result.valid) {
    throw new RangeError(result.message);
  }
  return result;
}
