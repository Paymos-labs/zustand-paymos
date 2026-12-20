/**
 * Server-only Paymos Merchant API v1 BFF client (`PaymosBffServerClient`) covering
 * all canonical Merchant API v1 routes with strict domain fidelity, RFC 9457 error
 * handling, 1 MiB response cap, redirect refusal, and `confirmed_from` cursor binding.
 *
 * Strictly under `zustand-paymos/server` (uses `node:crypto` via `./signer.js`).
 */

import { lookup as nodeDnsLookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";

import {
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosWithdrawalNetwork,
  isPaymosWithdrawalStatus,
  isValidPaymosChainId,
  MAX_PAYLOAD_BYTES,
  MAX_UNIX_TIMESTAMP_SECONDS,
  PAYMOS_API_BASE_URL,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_TIME_PATH,
  PAYMOS_USER_AGENT,
} from "./catalog.js";
import {
  parseRetryAfterSeconds,
  parseStrictJsonObject,
  parseStrictJsonValue,
  PaymosHttpError,
  PaymosPartitionConflictError,
} from "./problemDetails.js";
import {
  assertNoCredentialLeak,
  assertNoNumericFinancialFields,
  assertValidCancelReason,
  assertValidCustomerFeePercent,
  assertValidExternalId,
  assertValidExternalOrderId,
  assertValidInvoiceId,
  assertValidProjectId,
  isCanonicalNonNegativeDecimal18,
  isCanonicalPositiveDecimal18,
  sanitizePaymosInvoiceState,
  validateCreateInvoiceInput,
  validateCreatePaymentChannelInput,
  validateCreateRefundInput,
  validateCreateWithdrawalInput,
} from "./reconcile.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  containsNonWidgetSecretPrefix,
  isCleanAllowingWidgetToken,
  isWellFormedUtf8String,
  redactSecrets,
} from "./redactor.js";
import {
  encodePathSegment,
  normalizeApiBaseUrl,
  PaymosMerchantSigner,
  type QueryParamsInput,
} from "./signer.js";
import type {
  ConfirmPaymosInvoicePaymentInput,
  CreatePaymosInvoiceInput,
  CreatePaymosPaymentChannelInput,
  CreatePaymosRefundInput,
  CreatePaymosWithdrawalInput,
  ListPaymosInvoicesQuery,
  ListPaymosInvoicesResult,
  ListPaymosPaymentChannelDepositsQuery,
  ListPaymosPaymentChannelDepositsResult,
  ListPaymosPaymentChannelsQuery,
  ListPaymosPaymentChannelsResult,
  ListPaymosRefundsQuery,
  ListPaymosRefundsResult,
  ListPaymosWithdrawalsQuery,
  ListPaymosWithdrawalsResult,
  PaymosAssetBalance,
  PaymosInvoiceState,
  PaymosKeyEnvironment,
  PaymosKeyScope,
  PaymosPaymentChannelDepositFeedBlockage,
  PaymosPaymentChannelDepositRecord,
  PaymosPaymentChannelDepositStatus,
  PaymosPaymentChannelNetworkInfo,
  PaymosPaymentChannelRecord,
  PaymosPaymentChannelStatus,
  PaymosPaymentChannelTokenInfo,
  PaymosRefundRecord,
  PaymosSystemTimeResult,
  PaymosWithdrawalRecord,
  SimulatePaymosInvoicePaymentInput,
  SimulatePaymosPaymentChannelDepositInput,
} from "./types.js";

export type ServerFetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface ServerDnsLookupResult {
  readonly address: string;
  readonly family: 4 | 6;
}

export type ServerDnsLookupLike = (hostname: string) => Promise<readonly ServerDnsLookupResult[]>;

export interface PaymosBffServerClientOptions {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly baseUrl?: string | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly defaultProjectId?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly nowSeconds?: (() => number) | undefined;
  readonly fetch?: ServerFetchLike | undefined;
  readonly dnsLookup?: ServerDnsLookupLike | undefined;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 60_000;
const MAX_LIST_UNIX_TIMESTAMP_SECONDS = 253_402_300_799;
const MAX_CURSOR_BINDINGS = 512;

const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const CONTENT_LENGTH_DIGITS_RE = /^(?:0|[1-9]\d*)$/;
const RFC3339_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/;

const ALLOWED_INVOICE_LIST_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
  "cursor",
  "limit",
]);

const ALLOWED_WITHDRAWAL_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
]);

const ALLOWED_REFUND_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "invoice_id",
  "status",
  "created_from",
  "created_to",
]);

const ALLOWED_PAYMENT_CHANNEL_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_id",
  "project_id",
]);

const ALLOWED_DEPOSIT_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "project_id",
  "payment_channel_id",
  "confirmed_from",
]);

const ALLOWED_CONFIRM_PAYMENT_FIELDS: ReadonlySet<string> = new Set(["currency", "network"]);
const ALLOWED_SIMULATE_INVOICE_FIELDS: ReadonlySet<string> = new Set(["stage"]);
const ALLOWED_SIMULATE_DEPOSIT_FIELDS: ReadonlySet<string> = new Set([
  "amount",
  "currency",
  "network",
  "stage",
]);
const SANDBOX_INVOICE_SIMULATE_STAGES: ReadonlySet<string> = new Set([
  "paid",
  "overpaid",
  "underpay",
  "cancel",
]);
const SANDBOX_DEPOSIT_SIMULATE_STAGES: ReadonlySet<string> = new Set([
  "confirming",
  "reorged",
  "confirmed",
]);
const SANDBOX_REFUND_STATUSES: ReadonlySet<string> = new Set([
  "completed",
  "failed",
  "cancelled",
]);
const PAYMENT_CHANNEL_STATUS_SET: ReadonlySet<string> = new Set([
  "active",
  "blocked",
  "provisioning",
]);
const WITHDRAWAL_TERMINAL_STATUS_SET: ReadonlySet<string> = new Set([
  "completed",
  "failed",
  "cancelled",
]);
const DEPOSIT_STATUS_SET: ReadonlySet<string> = new Set(["confirming", "reorged", "confirmed"]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  return Object.prototype.toString.call(value) === "[object Object]";
}

function isValidUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_UNIX_TIMESTAMP_SECONDS
  );
}

function isValidListUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= MAX_LIST_UNIX_TIMESTAMP_SECONDS
  );
}

function parseStrictRfc3339Millis(value: unknown, fieldName: string): number {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 64 ||
    containsControlChar(value) ||
    containsLoneSurrogate(value)
  ) {
    throw new RangeError(`${fieldName} must be a strict RFC 3339 timestamp string.`);
  }
  const match = RFC3339_TIMESTAMP_RE.exec(value);
  if (!match) {
    throw new RangeError(`${fieldName} must be a strict RFC 3339 timestamp string.`);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 60) {
    throw new RangeError(`${fieldName} contains an out-of-range RFC 3339 date/time component.`);
  }
  if (match[9] !== undefined && match[10] !== undefined) {
    const tzH = Number(match[9]);
    const tzM = Number(match[10]);
    if (tzH > 23 || tzM > 59) {
      throw new RangeError(`${fieldName} contains an invalid RFC 3339 timezone offset.`);
    }
  }
  const maxDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day < 1 || day > maxDay) {
    throw new RangeError(`${fieldName} contains an invalid calendar date.`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new RangeError(`${fieldName} is not a valid RFC 3339 timestamp.`);
  }
  return ms;
}

function isPaymosPaymentChannelStatus(value: unknown): value is PaymosPaymentChannelStatus {
  return typeof value === "string" && PAYMENT_CHANNEL_STATUS_SET.has(value);
}

function normalizeUniqueStatusFilter<T extends string>(
  raw: unknown,
  validator: (value: unknown) => value is T,
  label: string,
): T | readonly T[] {
  if (Array.isArray(raw)) {
    if (raw.length === 0) {
      throw new RangeError(`${label} filter array must not be empty.`);
    }
    const seen = new Set<string>();
    const out: T[] = [];
    for (const item of raw) {
      if (!validator(item)) {
        throw new RangeError(`Invalid ${label} filter value.`);
      }
      if (seen.has(item)) {
        throw new RangeError(`Duplicate ${label} filter value "${item}" is not allowed.`);
      }
      seen.add(item);
      out.push(item);
    }
    return out;
  }
  if (!validator(raw)) {
    throw new RangeError(`Invalid ${label} filter value.`);
  }
  return raw;
}

function assertCleanWireString(value: unknown, fieldName: string, maxLen = 256): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLen ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new RangeError(`Paymos response field "${fieldName}" must be a clean UTF-8 string.`);
  }
  return value;
}

function assertCleanOptionalId(
  value: unknown,
  fieldName: string,
  maxLen = 128,
): string | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > maxLen ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsNonWidgetSecretPrefix(value)
  ) {
    throw new RangeError(
      `${fieldName} must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  return value.trim();
}

function normalizeOptionalSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsAnchoredSecretPrefix(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

function normalizeOptionalWidgetSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsNonWidgetSecretPrefix(trimmed) ||
    !isCleanAllowingWidgetToken(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

function normalizeOptionalHttpsUrl(value: unknown, fieldName: string): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 2_048 ||
    !value.startsWith("https://") ||
    !PRINTABLE_ASCII_RE.test(value) ||
    containsControlChar(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new RangeError(`${fieldName} must be a valid https:// URL or null.`);
  }
  return value;
}

const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;
const IPV6_HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;

const BLOCKED_IPV4_CIDRS: readonly (readonly [bigint, number])[] = Object.freeze([
  [0x00000000n, 8], // 0.0.0.0/8
  [0x0a000000n, 8], // 10.0.0.0/8
  [0x64400000n, 10], // 100.64.0.0/10 (CGNAT)
  [0x7f000000n, 8], // 127.0.0.0/8 (loopback)
  [0xa9fe0000n, 16], // 169.254.0.0/16 (link-local / metadata)
  [0xac100000n, 12], // 172.16.0.0/12
  [0xc0000000n, 24], // 192.0.0.0/24
  [0xc0000200n, 24], // 192.0.2.0/24
  [0xc0586300n, 24], // 192.88.99.0/24 (6to4 relay)
  [0xc0a80000n, 16], // 192.168.0.0/16
  [0xc6120000n, 15], // 198.18.0.0/15
  [0xc6336400n, 24], // 198.51.100.0/24
  [0xcb007100n, 24], // 203.0.113.0/24
  [0xe0000000n, 4], // 224.0.0.0/4 (multicast)
  [0xf0000000n, 4], // 240.0.0.0/4 (reserved/broadcast)
]);

const BLOCKED_IPV6_CIDRS: readonly (readonly [bigint, number])[] = Object.freeze([
  [0n, 96], // ::/96 (unspecified, loopback ::1, deprecated IPv4-compatible ::x.y.z.w)
  [0x0100n << 112n, 64], // 100::/64 (RFC 6666 discard-only)
  [0xfc00n << 112n, 7], // fc00::/7 (ULA)
  [0xfe80n << 112n, 10], // fe80::/10 (link-local)
  [0xfec0n << 112n, 10], // fec0::/10 (site-local deprecated)
  [(0x0064n << 112n) | (0xff9bn << 96n), 96], // 64:ff9b::/96 (NAT64 well-known)
  [(0x0064n << 112n) | (0xff9bn << 96n) | (0x0001n << 80n), 48], // 64:ff9b:1::/48 (NAT64 local-use)
  [0x2002n << 112n, 16], // 2002::/16 (6to4)
  [0x2001n << 112n, 32], // 2001::/32 (Teredo)
  [0x20010002n << 96n, 48], // 2001:2::/48 (RFC 5180 benchmarking)
  [0x20010db8n << 96n, 32], // 2001:db8::/32 (RFC 3849 documentation)
  [0xffffn << 48n, 96], // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated)
  [0xffffn << 32n, 96], // ::ffff:0:0/96 (IPv4-mapped IPv6)
  [0xff00n << 112n, 8], // ff00::/8 (multicast)
]);

function cidrMatches(addr: bigint, prefix: bigint, prefixLen: number, totalBits: number): boolean {
  const shift = BigInt(totalBits - prefixLen);
  return (addr >> shift) === (prefix >> shift);
}

function parseIpv4ToBigInt(rawIp: string): bigint | null {
  const parts = rawIp.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!IPV4_OCTET_RE.test(part)) return null;
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) return null;
    value = (value << 8n) | BigInt(num);
  }
  return value;
}

function parseIpv6ToBigInt(rawIp: string): bigint | null {
  let ip = rawIp;
  if (ip.startsWith("[") && ip.endsWith("]")) {
    ip = ip.slice(1, -1);
  }
  if (ip.length === 0 || ip.length > 64 || ip.includes("%")) {
    return null;
  }

  let embeddedIpv4: bigint | null = null;
  const lastColon = ip.lastIndexOf(":");
  if (lastColon >= 0 && ip.slice(lastColon + 1).includes(".")) {
    const v4Part = ip.slice(lastColon + 1);
    embeddedIpv4 = parseIpv4ToBigInt(v4Part);
    if (embeddedIpv4 === null) return null;
    ip = ip.slice(0, lastColon);
    if (ip === ":") ip = "::";
  }

  const doubleColonParts = ip.split("::");
  if (doubleColonParts.length > 2) return null;

  const leftGroups =
    doubleColonParts[0] !== undefined && doubleColonParts[0].length > 0
      ? doubleColonParts[0].split(":")
      : [];
  const rightGroups =
    doubleColonParts.length === 2 && doubleColonParts[1] !== undefined && doubleColonParts[1].length > 0
      ? doubleColonParts[1].split(":")
      : [];

  const targetHextets = embeddedIpv4 !== null ? 6 : 8;
  const explicitCount = leftGroups.length + rightGroups.length;
  if (doubleColonParts.length === 1) {
    if (explicitCount !== targetHextets) return null;
  } else if (explicitCount > targetHextets) {
    return null;
  }

  const zeroCount = targetHextets - explicitCount;
  const allGroups: bigint[] = [];

  for (const g of leftGroups) {
    if (!IPV6_HEXTET_RE.test(g)) return null;
    allGroups.push(BigInt(parseInt(g, 16)));
  }
  for (let z = 0; z < zeroCount; z += 1) {
    allGroups.push(0n);
  }
  for (const g of rightGroups) {
    if (!IPV6_HEXTET_RE.test(g)) return null;
    allGroups.push(BigInt(parseInt(g, 16)));
  }
  if (embeddedIpv4 !== null) {
    allGroups.push((embeddedIpv4 >> 16n) & 0xffffn);
    allGroups.push(embeddedIpv4 & 0xffffn);
  }
  if (allGroups.length !== 8) return null;

  let value = 0n;
  for (const group of allGroups) {
    value = (value << 16n) | group;
  }
  return value;
}

/**
 * Classifies whether a literal IPv4 or IPv6 address falls into any SSRF-disallowed
 * CIDR block (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`,
 * `172.16.0.0/12`, `192.168.0.0/16`, `192.88.99.0/24`, `::/128`, `::1`, `fc00::/7`,
 * `fe80::/10`, `fec0::/10`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`,
 * `::ffff:0:0/96`, multicast/reserved). Fails closed (`true`) on malformed/zone-id IPs.
 */
export function isBlockedSsrfIpAddress(
  rawIp: string,
  options?: { readonly allowLoopback?: boolean | undefined },
): boolean {
  if (typeof rawIp !== "string" || rawIp.length === 0 || rawIp.length > 64) {
    return true;
  }
  const allowLoopback = options?.allowLoopback === true;

  const v4 = parseIpv4ToBigInt(rawIp);
  if (v4 !== null) {
    if (allowLoopback && cidrMatches(v4, 0x7f000000n, 8, 32)) {
      return false;
    }
    for (const [prefix, len] of BLOCKED_IPV4_CIDRS) {
      if (cidrMatches(v4, prefix, len, 32)) return true;
    }
    return false;
  }

  const v6 = parseIpv6ToBigInt(rawIp);
  if (v6 !== null) {
    if (allowLoopback && v6 === 1n) {
      return false;
    }
    for (const [prefix, len] of BLOCKED_IPV6_CIDRS) {
      if (cidrMatches(v6, prefix, len, 128)) return true;
    }
    return false;
  }

  return true;
}

function isLoopbackHostLabel(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "::1" || lower === "[::1]";
}

interface RawTransportResponse {
  readonly status: number;
  readonly statusText: string;
  readonly retryAfter: string | null;
  readonly bytes: Buffer;
}

async function readBoundedResponse(
  response: Response,
  maxBytes: number,
  options?: {
    readonly signal?: AbortSignal | undefined;
    readonly isTimedOut?: (() => boolean) | undefined;
  },
): Promise<
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" | "timeout" }
> {
  const signal = options?.signal;
  const checkTimedOut = (): boolean => Boolean(options?.isTimedOut?.() || signal?.aborted);
  try {
    if (checkTimedOut()) {
      if (response.body && typeof response.body.cancel === "function") {
        await response.body.cancel().catch(() => {});
      }
      return { ok: false, reason: "timeout" };
    }

    const cl = response.headers?.get("content-length");
    if (cl !== null && cl !== undefined) {
      const trimmedCl = cl.trim();
      if (CONTENT_LENGTH_DIGITS_RE.test(trimmedCl)) {
        const declared = Number(trimmedCl);
        if (trimmedCl.length > 15 || !Number.isSafeInteger(declared) || declared > maxBytes) {
          if (response.body && typeof response.body.cancel === "function") {
            await response.body.cancel().catch(() => {});
          }
          return { ok: false, reason: "payload_too_large" };
        }
      }
    }

    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;

      let detachAbort: (() => void) | undefined;
      const abortPromise = signal
        ? new Promise<never>((_resolve, reject) => {
            const onAbort = (): void => {
              void reader.cancel().catch(() => {});
              reject(new Error("UPSTREAM_TIMEOUT"));
            };
            if (signal.aborted) {
              onAbort();
              return;
            }
            signal.addEventListener("abort", onAbort, { once: true });
            detachAbort = () => signal.removeEventListener("abort", onAbort);
          })
        : undefined;

      try {
        while (true) {
          if (checkTimedOut()) {
            await reader.cancel().catch(() => {});
            return { ok: false, reason: "timeout" };
          }
          const readPromise = reader.read();
          const next = abortPromise ? await Promise.race([readPromise, abortPromise]) : await readPromise;
          if (next.done) break;
          const chunk = next.value;
          if (!(chunk instanceof Uint8Array)) continue;
          total += chunk.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            return { ok: false, reason: "payload_too_large" };
          }
          chunks.push(chunk);
        }
      } catch {
        if (checkTimedOut()) {
          await reader.cancel().catch(() => {});
          return { ok: false, reason: "timeout" };
        }
        return { ok: false, reason: "stream_error" };
      } finally {
        detachAbort?.();
        try {
          reader.releaseLock();
        } catch {
          // Reader may already be cancelled on timeout.
        }
      }
      if (checkTimedOut()) {
        return { ok: false, reason: "timeout" };
      }
      return { ok: true, bytes: Buffer.concat(chunks, total) };
    }

    const ab = await response.arrayBuffer();
    if (checkTimedOut()) {
      return { ok: false, reason: "timeout" };
    }
    if (ab.byteLength > maxBytes) {
      return { ok: false, reason: "payload_too_large" };
    }
    return { ok: true, bytes: Buffer.from(ab) };
  } catch {
    return { ok: false, reason: checkTimedOut() ? "timeout" : "stream_error" };
  }
}

async function resolveAndValidateUpstreamIp(
  parsedUrl: URL,
  allowLoopbackHttp: boolean,
  customDnsLookup: ServerDnsLookupLike | undefined,
  deadlineMs: number,
): Promise<{ readonly address: string; readonly family: 4 | 6 }> {
  const bareHost = parsedUrl.hostname.startsWith("[") && parsedUrl.hostname.endsWith("]")
    ? parsedUrl.hostname.slice(1, -1)
    : parsedUrl.hostname;
  const allowLoopback =
    allowLoopbackHttp && parsedUrl.protocol === "http:" && isLoopbackHostLabel(parsedUrl.hostname);

  const literalFamily = isIP(bareHost);
  if (literalFamily === 4 || literalFamily === 6) {
    if (isBlockedSsrfIpAddress(bareHost, { allowLoopback })) {
      throw new Error("SSRF_BLOCKED");
    }
    return { address: bareHost, family: literalFamily };
  }

  const remainingMs = deadlineMs - Date.now();
  if (remainingMs <= 0) {
    throw new Error("UPSTREAM_TIMEOUT");
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  let records: readonly ServerDnsLookupResult[];
  try {
    const lookupPromise: Promise<readonly ServerDnsLookupResult[]> = customDnsLookup
      ? customDnsLookup(bareHost)
      : nodeDnsLookup(bareHost, { all: true, verbatim: true }).then((list) =>
          list.map((entry) => ({
            address: entry.address,
            family: entry.family === 6 ? (6 as const) : (4 as const),
          })),
        );
    records = await Promise.race([
      lookupPromise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error("UPSTREAM_TIMEOUT")), remainingMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new Error("DNS_EMPTY");
  }

  // Validate EVERY resolved record (fail closed if any A/AAAA record points at a blocked CIDR).
  for (const rec of records) {
    if (
      !rec ||
      typeof rec.address !== "string" ||
      (rec.family !== 4 && rec.family !== 6) ||
      isBlockedSsrfIpAddress(rec.address, { allowLoopback })
    ) {
      throw new Error("SSRF_BLOCKED");
    }
  }

  return { address: records[0]!.address, family: records[0]!.family };
}

async function executeNodePinnedTransport(params: {
  readonly method: "GET" | "POST";
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: string | undefined;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  readonly allowLoopbackHttp: boolean;
  readonly dnsLookup?: ServerDnsLookupLike | undefined;
  readonly redactionSecrets: readonly string[];
}): Promise<RawTransportResponse> {
  const parsedUrl = new URL(params.url);
  const deadlineMs = Date.now() + params.timeoutMs;

  let pinned: { readonly address: string; readonly family: 4 | 6 };
  try {
    pinned = await resolveAndValidateUpstreamIp(
      parsedUrl,
      params.allowLoopbackHttp,
      params.dnsLookup,
      deadlineMs,
    );
  } catch (err) {
    if (err instanceof Error && err.message === "SSRF_BLOCKED") {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "upstream_ssrf_blocked",
        title: "Bad Gateway",
        detail: "Upstream Paymos API resolved to a disallowed network address.",
        secrets: params.redactionSecrets,
      });
    }
    throw PaymosHttpError.fromProblemInput({
      status: 502,
      code: "upstream_unreachable",
      title: "Bad Gateway",
      detail: "Upstream Paymos API request failed or timed out.",
      secrets: params.redactionSecrets,
    });
  }

  const remainingMs = deadlineMs - Date.now();
  if (remainingMs <= 0) {
    throw PaymosHttpError.fromProblemInput({
      status: 502,
      code: "upstream_unreachable",
      title: "Bad Gateway",
      detail: "Upstream Paymos API request failed or timed out.",
      secrets: params.redactionSecrets,
    });
  }

  const isHttps = parsedUrl.protocol === "https:";
  const bodyBuf = params.body !== undefined ? Buffer.from(params.body, "utf8") : undefined;
  const reqHeaders: Record<string, string> = {
    ...params.headers,
    Host: parsedUrl.host,
    ...(bodyBuf !== undefined ? { "Content-Length": String(bodyBuf.byteLength) } : {}),
  };
  const port = parsedUrl.port ? Number(parsedUrl.port) : isHttps ? 443 : 80;
  const requestPath = `${parsedUrl.pathname}${parsedUrl.search}`;
  const bareHost =
    parsedUrl.hostname.startsWith("[") && parsedUrl.hostname.endsWith("]")
      ? parsedUrl.hostname.slice(1, -1)
      : parsedUrl.hostname;

  return new Promise<RawTransportResponse>((resolve, reject) => {
    let settled = false;
    let activeRes: http.IncomingMessage | undefined;
    const finishResolve = (val: RawTransportResponse): void => {
      if (settled) return;
      settled = true;
      clearTimeout(wallTimer);
      resolve(val);
    };
    const finishReject = (err: PaymosHttpError): void => {
      if (settled) return;
      settled = true;
      clearTimeout(wallTimer);
      try {
        activeRes?.destroy();
      } catch {
        // Ignore stream destroy errors.
      }
      try {
        req.destroy();
      } catch {
        // Ignore request destroy errors.
      }
      reject(err);
    };

    const req = isHttps
      ? https.request({
          protocol: "https:",
          host: pinned.address,
          family: pinned.family,
          port,
          path: requestPath,
          method: params.method,
          headers: reqHeaders,
          agent: false,
          servername: isIP(bareHost) === 0 ? bareHost : undefined,
          rejectUnauthorized: true,
        })
      : http.request({
          protocol: "http:",
          host: pinned.address,
          family: pinned.family,
          port,
          path: requestPath,
          method: params.method,
          headers: reqHeaders,
          agent: false,
        });

    const wallTimer = setTimeout(() => {
      finishReject(
        PaymosHttpError.fromProblemInput({
          status: 502,
          code: "upstream_unreachable",
          title: "Bad Gateway",
          detail: "Upstream Paymos API request failed or timed out.",
          secrets: params.redactionSecrets,
        }),
      );
    }, remainingMs);

    req.on("error", () => {
      finishReject(
        PaymosHttpError.fromProblemInput({
          status: 502,
          code: "upstream_unreachable",
          title: "Bad Gateway",
          detail: "Upstream Paymos API request failed or timed out.",
          secrets: params.redactionSecrets,
        }),
      );
    });

    req.on("response", (res) => {
      activeRes = res;
      const status = res.statusCode ?? 0;
      const statusText = res.statusMessage ?? "";

      if (status === 0 || (status >= 300 && status <= 399)) {
        finishReject(
          PaymosHttpError.fromProblemInput({
            status: 502,
            code: "upstream_redirect_forbidden",
            title: "Bad Gateway",
            detail: "Upstream Paymos API returned an unexpected HTTP redirect.",
            secrets: params.redactionSecrets,
          }),
        );
        return;
      }

      const rawCl = res.headers["content-length"];
      const clStr = Array.isArray(rawCl) ? rawCl[0] : rawCl;
      if (typeof clStr === "string") {
        const trimmedCl = clStr.trim();
        if (CONTENT_LENGTH_DIGITS_RE.test(trimmedCl)) {
          const declared = Number(trimmedCl);
          if (
            trimmedCl.length > 15 ||
            !Number.isSafeInteger(declared) ||
            declared > params.maxResponseBytes
          ) {
            finishReject(
              PaymosHttpError.fromProblemInput({
                status: 502,
                code: "response_too_large",
                title: "Bad Gateway",
                detail: `Upstream Paymos API response exceeded maximum allowed size (${params.maxResponseBytes} bytes).`,
                secrets: params.redactionSecrets,
              }),
            );
            return;
          }
        }
      }

      const chunks: Buffer[] = [];
      let total = 0;

      res.on("data", (chunk: Buffer | string) => {
        if (settled) return;
        const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
        total += buf.byteLength;
        if (total > params.maxResponseBytes) {
          finishReject(
            PaymosHttpError.fromProblemInput({
              status: 502,
              code: "response_too_large",
              title: "Bad Gateway",
              detail: `Upstream Paymos API response exceeded maximum allowed size (${params.maxResponseBytes} bytes).`,
              secrets: params.redactionSecrets,
            }),
          );
          return;
        }
        chunks.push(buf);
      });

      res.on("end", () => {
        const rawRa = res.headers["retry-after"];
        const retryAfter = Array.isArray(rawRa) ? (rawRa[0] ?? null) : (rawRa ?? null);
        finishResolve({
          status,
          statusText,
          retryAfter,
          bytes: Buffer.concat(chunks, total),
        });
      });

      res.on("error", () => {
        finishReject(
          PaymosHttpError.fromProblemInput({
            status: 502,
            code: "upstream_unreachable",
            title: "Bad Gateway",
            detail: "Upstream Paymos API response stream terminated unexpectedly.",
            secrets: params.redactionSecrets,
          }),
        );
      });
    });

    if (bodyBuf !== undefined) {
      req.end(bodyBuf);
    } else {
      req.end();
    }
  });
}

export function normalizeRefundRecord(raw: unknown, expectedIsTest: boolean): PaymosRefundRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos refund response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(raw);
  const withdrawalId = assertCleanWireString(raw.withdrawal_id, "withdrawal_id", 128);
  const invoiceId = assertValidInvoiceId(raw.invoice_id);
  if (raw.mode !== "full" && raw.mode !== "overpayment") {
    throw new RangeError("Paymos refund response has invalid mode.");
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos refund response has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosPaymentChannelNetwork(raw.network)) {
    throw new RangeError(
      "Paymos refund response has invalid network (NEAR and SUI are deposit-only).",
    );
  }
  if (!isCanonicalPositiveDecimal18(raw.amount)) {
    throw new RangeError(
      "Paymos refund response amount must be a positive canonical decimal string (up to 18 decimals).",
    );
  }
  if (typeof raw.status !== "string" || !isPaymosWithdrawalStatus(raw.status)) {
    throw new RangeError("Paymos refund response has invalid withdrawal/refund status.");
  }
  const firstSender = assertCleanWireString(raw.first_sender, "first_sender", 256);
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos refund response is missing valid created_at.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos refund response requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(withdrawalId, expectedIsTest, raw.is_test);
  }
  if (raw.type !== undefined && raw.type !== "refund") {
    throw new RangeError('Paymos refund response field "type" must be "refund".');
  }
  const projectId = assertValidProjectId(raw.project_id);
  const destinationAddress = normalizeOptionalSafeString(raw.destination_address, 256);
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    withdrawal_id: withdrawalId,
    invoice_id: invoiceId,
    mode: raw.mode,
    amount: raw.amount,
    currency: raw.currency,
    network: raw.network,
    status: raw.status,
    first_sender: firstSender,
    created_at: raw.created_at,
    type: "refund",
    project_id: projectId,
    is_test: raw.is_test,
    ...(typeof raw.external_order_id === "string"
      ? { external_order_id: assertValidExternalOrderId(raw.external_order_id, 200, false) }
      : {}),
    ...(typeof raw.is_final === "boolean" ? { is_final: raw.is_final } : {}),
    ...(isValidUnixSeconds(raw.completed_at) ? { completed_at: raw.completed_at } : {}),
    ...(destinationAddress !== undefined ? { destination_address: destinationAddress } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
  });
}

export function normalizeWithdrawalRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosWithdrawalRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos withdrawal response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(raw);

  const withdrawalId = assertCleanWireString(raw.withdrawal_id, "withdrawal_id", 128);
  const externalOrderId = assertValidExternalOrderId(raw.external_order_id, 200, false);
  if (typeof raw.status !== "string" || !isPaymosWithdrawalStatus(raw.status)) {
    throw new RangeError("Paymos withdrawal response has invalid status.");
  }
  const expectedIsFinal = WITHDRAWAL_TERMINAL_STATUS_SET.has(raw.status);
  if (typeof raw.is_final !== "boolean") {
    throw new RangeError("Paymos withdrawal response requires strict boolean is_final.");
  }
  if (raw.is_final !== expectedIsFinal) {
    throw new RangeError(
      `Paymos withdrawal is_final (${String(raw.is_final)}) contradicts status "${raw.status}".`,
    );
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos withdrawal response requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(withdrawalId, expectedIsTest, raw.is_test);
  }
  if (!isCanonicalPositiveDecimal18(raw.amount)) {
    throw new RangeError(
      "Paymos withdrawal response amount must be a positive canonical decimal string (up to 18 decimals).",
    );
  }
  let fee: string | undefined;
  if (raw.fee !== undefined && raw.fee !== null) {
    if (!isCanonicalNonNegativeDecimal18(raw.fee)) {
      throw new RangeError(
        "Paymos withdrawal response fee must be a non-negative canonical decimal string (up to 18 decimals).",
      );
    }
    fee = raw.fee;
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos withdrawal response has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosWithdrawalNetwork(raw.network)) {
    throw new RangeError(
      "Paymos withdrawal response has invalid network (NEAR and SUI are deposit-only).",
    );
  }
  const destinationAddress = assertCleanWireString(
    raw.destination_address,
    "destination_address",
    256,
  );
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos withdrawal response is missing valid created_at.");
  }
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    withdrawal_id: withdrawalId,
    external_order_id: externalOrderId,
    status: raw.status,
    is_final: raw.is_final,
    is_test: raw.is_test,
    amount: raw.amount,
    ...(fee !== undefined ? { fee } : {}),
    currency: raw.currency,
    network: raw.network,
    destination_address: destinationAddress,
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
    created_at: raw.created_at,
    ...(isValidUnixSeconds(raw.completed_at) ? { completed_at: raw.completed_at } : {}),
    ...(isValidUnixSeconds(raw.failed_at) ? { failed_at: raw.failed_at } : {}),
    ...(isValidUnixSeconds(raw.cancelled_at) ? { cancelled_at: raw.cancelled_at } : {}),
  });
}

export function normalizePaymentChannelRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosPaymentChannelRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalId: true });
  assertNoNumericFinancialFields(raw);

  const id = assertCleanWireString(raw.id, "id", 128);
  const projectId = assertValidProjectId(raw.project_id);
  const externalId = assertValidExternalId(raw.external_id, 128);
  const status = assertCleanWireString(raw.status, "status", 64);

  if (typeof raw.is_accepting_payments !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_accepting_payments.");
  }
  if (typeof raw.is_fully_provisioned !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_fully_provisioned.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(id, expectedIsTest, raw.is_test);
  }
  if (
    typeof raw.applied_fee_percent !== "number" ||
    !Number.isFinite(raw.applied_fee_percent) ||
    raw.applied_fee_percent < 0 ||
    raw.applied_fee_percent > 100
  ) {
    throw new RangeError("Paymos payment channel response has invalid numeric applied_fee_percent.");
  }
  const customerFeePercent = assertValidCustomerFeePercent(raw.customer_fee_percent);
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos payment channel response has invalid created_at.");
  }
  if (!isValidUnixSeconds(raw.updated_at)) {
    throw new RangeError("Paymos payment channel response has invalid updated_at.");
  }
  if (!Array.isArray(raw.networks)) {
    throw new RangeError("Paymos payment channel response requires a networks array.");
  }

  const networks: PaymosPaymentChannelNetworkInfo[] = [];
  for (const rawNet of raw.networks) {
    if (!isPlainRecord(rawNet)) {
      throw new RangeError("Each payment channel network entry must be a JSON object.");
    }
    if (typeof rawNet.network !== "string" || !isPaymosPaymentChannelNetwork(rawNet.network)) {
      throw new RangeError(
        "Paymos payment channel network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).",
      );
    }
    const netStatus = assertCleanWireString(rawNet.status, "networks[].status", 64);
    const address =
      rawNet.address === null || rawNet.address === undefined
        ? null
        : assertCleanWireString(rawNet.address, "networks[].address", 256);
    if (!Array.isArray(rawNet.tokens)) {
      throw new RangeError("Each payment channel network entry requires a tokens array.");
    }
    const tokens: PaymosPaymentChannelTokenInfo[] = [];
    for (const rawTok of rawNet.tokens) {
      if (!isPlainRecord(rawTok)) {
        throw new RangeError("Each payment channel token entry must be a JSON object.");
      }
      if (typeof rawTok.symbol !== "string" || !isPaymosCryptoAsset(rawTok.symbol)) {
        throw new RangeError(
          "Payment channel token symbol must be a canonical Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
        );
      }
      let minimumDeposit: string | null;
      if (rawTok.minimum_deposit === null || rawTok.minimum_deposit === undefined) {
        minimumDeposit = null;
      } else if (isCanonicalNonNegativeDecimal18(rawTok.minimum_deposit)) {
        minimumDeposit = rawTok.minimum_deposit;
      } else {
        throw new RangeError(
          "Payment channel token minimum_deposit must be a canonical non-negative decimal string or null.",
        );
      }
      tokens.push(Object.freeze({ symbol: rawTok.symbol, minimum_deposit: minimumDeposit }));
    }
    networks.push(
      Object.freeze({
        network: rawNet.network,
        status: netStatus,
        address,
        tokens: Object.freeze(tokens),
      }),
    );
  }

  return Object.freeze({
    id,
    project_id: projectId,
    external_id: externalId,
    status,
    is_accepting_payments: raw.is_accepting_payments,
    is_fully_provisioned: raw.is_fully_provisioned,
    is_test: raw.is_test,
    applied_fee_percent: raw.applied_fee_percent,
    customer_fee_percent: customerFeePercent,
    networks: Object.freeze(networks),
    created_at: raw.created_at,
    updated_at: raw.updated_at,
  });
}

export function normalizePaymentChannelDepositRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosPaymentChannelDepositRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel deposit response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalId: true });
  assertNoNumericFinancialFields(raw);

  const id = assertCleanWireString(raw.id, "id", 128);
  if (typeof raw.status !== "string" || !DEPOSIT_STATUS_SET.has(raw.status)) {
    throw new RangeError("Paymos payment channel deposit has invalid status.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos payment channel deposit requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(id, expectedIsTest, raw.is_test);
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos payment channel deposit has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosPaymentChannelNetwork(raw.network)) {
    throw new RangeError(
      "Paymos payment channel deposit network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).",
    );
  }
  if (!isCanonicalPositiveDecimal18(raw.gross)) {
    throw new RangeError(
      "Paymos payment channel deposit gross must be a positive canonical decimal string.",
    );
  }

  let chainId: number | undefined;
  if (raw.chain_id !== undefined && raw.chain_id !== null) {
    if (!isValidPaymosChainId(raw.chain_id)) {
      throw new RangeError("Paymos payment channel deposit has invalid chain_id.");
    }
    chainId = raw.chain_id;
  }

  const fee =
    raw.fee !== undefined && raw.fee !== null
      ? (() => {
          if (!isCanonicalNonNegativeDecimal18(raw.fee)) {
            throw new RangeError("Paymos payment channel deposit fee must be a decimal string.");
          }
          return raw.fee;
        })()
      : undefined;

  const net =
    raw.net !== undefined && raw.net !== null
      ? (() => {
          if (!isCanonicalNonNegativeDecimal18(raw.net)) {
            throw new RangeError("Paymos payment channel deposit net must be a decimal string.");
          }
          return raw.net;
        })()
      : undefined;

  const paymentChannelId = normalizeOptionalSafeString(raw.payment_channel_id, 128);
  const projectId =
    raw.project_id !== undefined && raw.project_id !== null
      ? assertValidProjectId(raw.project_id)
      : undefined;
  const paymentChannelExternalId = normalizeOptionalWidgetSafeString(
    raw.payment_channel_external_id,
    128,
  );
  const contractAddress = normalizeOptionalSafeString(raw.contract_address, 256);
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const transferId = normalizeOptionalSafeString(raw.transfer_id, 128);
  const sourceAddress = normalizeOptionalSafeString(raw.source_address, 256);
  const destinationAddress = normalizeOptionalSafeString(raw.destination_address, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    id,
    status: raw.status as PaymosPaymentChannelDepositStatus,
    is_test: raw.is_test,
    currency: raw.currency,
    network: raw.network,
    gross: raw.gross,
    ...(paymentChannelId !== undefined ? { payment_channel_id: paymentChannelId } : {}),
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(paymentChannelExternalId !== undefined
      ? { payment_channel_external_id: paymentChannelExternalId }
      : {}),
    ...(typeof raw.is_final === "boolean" ? { is_final: raw.is_final } : {}),
    ...(chainId !== undefined ? { chain_id: chainId } : {}),
    ...(contractAddress !== undefined ? { contract_address: contractAddress } : {}),
    ...(fee !== undefined ? { fee } : {}),
    ...(net !== undefined ? { net } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(transferId !== undefined ? { transfer_id: transferId } : {}),
    ...(sourceAddress !== undefined ? { source_address: sourceAddress } : {}),
    ...(destinationAddress !== undefined ? { destination_address: destinationAddress } : {}),
    ...(typeof raw.block_height === "number" &&
    Number.isSafeInteger(raw.block_height) &&
    raw.block_height >= 0
      ? { block_height: raw.block_height }
      : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
    ...(isValidUnixSeconds(raw.created_at) ? { created_at: raw.created_at } : {}),
    ...(isValidUnixSeconds(raw.updated_at) ? { updated_at: raw.updated_at } : {}),
    ...(isValidUnixSeconds(raw.confirmed_at) ? { confirmed_at: raw.confirmed_at } : {}),
  });
}

export function normalizeBalancesPayload(raw: unknown): readonly PaymosAssetBalance[] {
  if (!Array.isArray(raw)) {
    throw new RangeError(
      "Paymos GET /v1/balances response must be a top-level JSON array of asset balances.",
    );
  }
  assertNoNumericFinancialFields(raw);

  const normalized: PaymosAssetBalance[] = [];
  for (const entry of raw) {
    if (!isPlainRecord(entry)) {
      throw new RangeError("Each Paymos balance item must be a JSON object.");
    }
    assertNoCredentialLeak(entry);
    if (typeof entry.currency !== "string" || !isPaymosCryptoAsset(entry.currency)) {
      throw new RangeError("Paymos balance entry contains unsupported crypto asset.");
    }
    if (!isCanonicalNonNegativeDecimal18(entry.available)) {
      throw new RangeError(
        "Paymos balance available amount must be a canonical non-negative decimal string (up to 18 decimals).",
      );
    }
    const parseOptBalance = (field: string, val: unknown): string | undefined => {
      if (val === undefined || val === null) return undefined;
      if (!isCanonicalNonNegativeDecimal18(val)) {
        throw new RangeError(
          `Paymos balance ${field} amount must be a canonical non-negative decimal string (up to 18 decimals).`,
        );
      }
      return val;
    };
    const pending = parseOptBalance("pending", entry.pending);
    const locked = parseOptBalance("locked", entry.locked);
    const total = parseOptBalance("total", entry.total);
    normalized.push(
      Object.freeze({
        currency: entry.currency,
        available: entry.available,
        ...(pending !== undefined ? { pending } : {}),
        ...(locked !== undefined ? { locked } : {}),
        ...(total !== undefined ? { total } : {}),
      }),
    );
  }

  return Object.freeze(normalized);
}

/**
 * Server-only Paymos Merchant API v1 BFF client covering all canonical routes:
 * `/v1/time`, `/v1/balances`, `/v1/invoices`, `/v1/withdrawals`, `/v1/refunds`,
 * `/v1/payment-channels`, `/v1/payment-channel-deposits`, and `/v1/sandbox/...`.
 */
export class PaymosBffServerClient {
  readonly #signer: PaymosMerchantSigner;
  readonly #defaultProjectId: string | undefined;
  readonly #timeoutMs: number;
  readonly #maxResponseBytes: number;
  readonly #allowLoopbackHttp: boolean;
  readonly #fetchFn: ServerFetchLike | undefined;
  readonly #dnsLookup: ServerDnsLookupLike | undefined;
  readonly #depositCursorBindings = new Map<string, number | undefined>();

  readonly baseUrl: string;
  readonly scope: PaymosKeyScope;
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;

  constructor(options: PaymosBffServerClientOptions) {
    if (!isPlainRecord(options)) {
      throw new RangeError("PaymosBffServerClient options must be a plain object.");
    }
    if (options.allowLoopbackHttp !== undefined && typeof options.allowLoopbackHttp !== "boolean") {
      throw new RangeError("allowLoopbackHttp must be a strict boolean.");
    }

    this.#signer = new PaymosMerchantSigner({
      apiKey: options.apiKey,
      apiSecret: options.apiSecret,
      nowSeconds: options.nowSeconds,
    });

    this.baseUrl = normalizeApiBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
      allowLoopbackHttp: options.allowLoopbackHttp,
    });
    this.scope = this.#signer.scope;
    this.environment = this.#signer.environment;
    this.isTest = this.#signer.isTest;

    this.#defaultProjectId =
      options.defaultProjectId !== undefined
        ? assertValidProjectId(options.defaultProjectId)
        : undefined;

    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs < MIN_TIMEOUT_MS ||
      timeoutMs > MAX_TIMEOUT_MS
    ) {
      throw new RangeError(
        `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
      );
    }
    this.#timeoutMs = timeoutMs;

    const maxResponseBytes = options.maxResponseBytes ?? MAX_PAYLOAD_BYTES;
    if (
      !Number.isSafeInteger(maxResponseBytes) ||
      maxResponseBytes < 1 ||
      maxResponseBytes > MAX_PAYLOAD_BYTES
    ) {
      throw new RangeError(`maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
    }
    this.#maxResponseBytes = maxResponseBytes;
    this.#allowLoopbackHttp = options.allowLoopbackHttp === true;
    if (options.fetch !== undefined && typeof options.fetch !== "function") {
      throw new RangeError("options.fetch must be a function when provided.");
    }
    if (options.dnsLookup !== undefined && typeof options.dnsLookup !== "function") {
      throw new RangeError("options.dnsLookup must be a function when provided.");
    }
    this.#fetchFn = options.fetch;
    this.#dnsLookup = options.dnsLookup;
  }

  #assertScope(required: PaymosKeyScope, operation: string): void {
    if (this.scope !== required) {
      throw new RangeError(
        required === "payout"
          ? `${operation} requires a Paymos Payout key (rk_live_* or rk_test_*).`
          : `${operation} requires a Paymos Payment key (pk_live_* or pk_test_*).`,
      );
    }
  }

  #sanitizeAndVerifyInvoice(raw: unknown): PaymosInvoiceState {
    const sanitized = sanitizePaymosInvoiceState(raw);
    if (sanitized.is_test !== this.isTest) {
      throw new PaymosPartitionConflictError(sanitized.invoice_id, this.isTest, sanitized.is_test);
    }
    return sanitized;
  }

  async #executeRawHttpRequest(
    method: "GET" | "POST",
    url: string,
    headers: Readonly<Record<string, string>>,
    serializedBody: string | undefined,
    redactionSecrets: readonly string[],
  ): Promise<RawTransportResponse> {
    if (this.#fetchFn === undefined) {
      return executeNodePinnedTransport({
        method,
        url,
        headers,
        body: serializedBody,
        timeoutMs: this.#timeoutMs,
        maxResponseBytes: this.#maxResponseBytes,
        allowLoopbackHttp: this.#allowLoopbackHttp,
        dnsLookup: this.#dnsLookup,
        redactionSecrets,
      });
    }

    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.#timeoutMs);

    try {
      let res: Response;
      try {
        const init: RequestInit = {
          method,
          headers,
          redirect: "manual",
          signal: controller.signal,
          ...(serializedBody !== undefined ? { body: serializedBody } : {}),
        };
        res = await this.#fetchFn(url, init);
      } catch {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "upstream_unreachable",
          title: "Bad Gateway",
          detail: "Upstream Paymos API request failed or timed out.",
          secrets: redactionSecrets,
        });
      }

      if (
        res.redirected === true ||
        res.type === "opaqueredirect" ||
        res.status === 0 ||
        (res.status >= 300 && res.status <= 399)
      ) {
        if (res.body && typeof res.body.cancel === "function") {
          await res.body.cancel().catch(() => {});
        }
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "upstream_redirect_forbidden",
          title: "Bad Gateway",
          detail: "Upstream Paymos API returned an unexpected HTTP redirect.",
          secrets: redactionSecrets,
        });
      }

      const bounded = await readBoundedResponse(res, this.#maxResponseBytes, {
        signal: controller.signal,
        isTimedOut: () => timedOut,
      });
      if (!bounded.ok) {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code:
            bounded.reason === "payload_too_large" ? "response_too_large" : "upstream_unreachable",
          title: "Bad Gateway",
          detail:
            bounded.reason === "payload_too_large"
              ? `Upstream Paymos API response exceeded maximum allowed size (${this.#maxResponseBytes} bytes).`
              : "Upstream Paymos API response stream terminated unexpectedly.",
          secrets: redactionSecrets,
        });
      }

      return {
        status: res.status,
        statusText: res.statusText,
        retryAfter: res.headers?.get("retry-after") ?? null,
        bytes: bounded.bytes,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async #executeSignedRequest(
    method: "GET" | "POST",
    path: string,
    query?: QueryParamsInput,
    body?: Readonly<Record<string, unknown>>,
  ): Promise<unknown> {
    const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
    const signed = this.#signer.sign({
      method,
      path,
      query,
      body: serializedBody,
    });
    const redactionSecrets = this.#signer.getRedactionSecrets();

    const url = `${this.baseUrl}${signed.path}${signed.query}`;
    const headers: Record<string, string> = {
      Authorization: signed.headers.Authorization,
      [PAYMOS_REQUEST_TIMESTAMP_HEADER]: signed.headers[PAYMOS_REQUEST_TIMESTAMP_HEADER],
      Accept: "application/json, application/problem+json",
      "User-Agent": PAYMOS_USER_AGENT,
      ...(serializedBody !== undefined ? { "Content-Type": "application/json; charset=utf-8" } : {}),
    };

    const res = await this.#executeRawHttpRequest(
      signed.method as "GET" | "POST",
      url,
      headers,
      serializedBody,
      redactionSecrets,
    );

    if (res.status < 200 || res.status > 299) {
      const retryAfterSeconds =
        res.status === 429 || res.status === 503
          ? parseRetryAfterSeconds(res.retryAfter)
          : undefined;
      throw PaymosHttpError.fromResponseBody(
        res.status,
        res.bytes,
        res.statusText,
        redactionSecrets,
        retryAfterSeconds,
      );
    }

    const parsed = parseStrictJsonValue(res.bytes, this.#maxResponseBytes);
    if (!parsed.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: "Upstream Paymos API returned invalid JSON.",
        secrets: redactionSecrets,
      });
    }

    return parsed.value;
  }

  /** Unsigned `GET /v1/time` returning canonical `server_time` (Unix seconds). */
  async getTime(): Promise<PaymosSystemTimeResult> {
    const redactionSecrets = this.#signer.getRedactionSecrets();
    const url = `${this.baseUrl}${PAYMOS_TIME_PATH}`;
    const res = await this.#executeRawHttpRequest(
      "GET",
      url,
      {
        Accept: "application/json, application/problem+json",
        "User-Agent": PAYMOS_USER_AGENT,
      },
      undefined,
      redactionSecrets,
    );

    if (res.status < 200 || res.status > 299) {
      throw PaymosHttpError.fromResponseBody(res.status, res.bytes, res.statusText, redactionSecrets);
    }

    const parsed = parseStrictJsonObject(res.bytes, this.#maxResponseBytes);
    if (!parsed.ok || !isValidUnixSeconds(parsed.value.server_time)) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: "Upstream Paymos /v1/time response is missing valid server_time.",
        secrets: redactionSecrets,
      });
    }

    return Object.freeze({
      server_time: parsed.value.server_time,
      raw: Object.freeze({ ...parsed.value }),
    });
  }

  /** Alias for {@link getTime} (`GET /v1/time`). */
  async getServerTime(): Promise<PaymosSystemTimeResult> {
    return this.getTime();
  }

  /** Signed `GET /v1/balances` (`rk_*` Payout key ONLY; top-level JSON array response). */
  async getBalances(): Promise<readonly PaymosAssetBalance[]> {
    this.#assertScope("payout", "getBalances");
    const raw = await this.#executeSignedRequest("GET", "/v1/balances");
    return normalizeBalancesPayload(raw);
  }

  /** Signed `POST /v1/invoices` (`pk_*` Payment key). */
  async createInvoice(input: CreatePaymosInvoiceInput): Promise<PaymosInvoiceState> {
    this.#assertScope("payment", "createInvoice");
    const body = validateCreateInvoiceInput(input, this.#defaultProjectId);
    if (body.project_id === undefined) {
      throw new RangeError('Invalid Paymos project_id (must match canonical "prj_*" format).');
    }
    const raw = await this.#executeSignedRequest("POST", "/v1/invoices", undefined, body);
    return this.#sanitizeAndVerifyInvoice(raw);
  }

  /** Signed `GET /v1/invoices/{id}` (`pk_*` Payment key). */
  async getInvoice(invoiceId: string): Promise<PaymosInvoiceState> {
    this.#assertScope("payment", "getInvoice");
    const validId = assertValidInvoiceId(invoiceId);
    const raw = await this.#executeSignedRequest(
      "GET",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}`,
    );
    const invoice = this.#sanitizeAndVerifyInvoice(raw);
    if (invoice.invoice_id !== validId) {
      throw new RangeError("Upstream Paymos invoice_id did not match requested invoiceId.");
    }
    return invoice;
  }

  /** Signed `GET /v1/invoices` (`pk_*`; closed query without `client_id`). */
  async listInvoices(query?: ListPaymosInvoicesQuery): Promise<ListPaymosInvoicesResult> {
    this.#assertScope("payment", "listInvoices");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listInvoices query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_INVOICE_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/invoices; allowed parameters are project_id, status, external_order_id, created_from, created_to, cursor, and limit (client_id is not supported).`,
          );
        }
      }
      if (query.project_id !== undefined) {
        q.project_id = assertValidProjectId(query.project_id);
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(query.status, isPaymosInvoiceStatus, "invoice status");
      }
      if (query.external_order_id !== undefined) {
        q.external_order_id = assertValidExternalOrderId(query.external_order_id, 128, false);
      }
      let createdFrom: number | undefined;
      if (query.created_from !== undefined) {
        if (!isValidListUnixSeconds(query.created_from)) {
          throw new RangeError(
            `created_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdFrom = query.created_from;
        q.created_from = createdFrom;
      }
      let createdTo: number | undefined;
      if (query.created_to !== undefined) {
        if (!isValidListUnixSeconds(query.created_to)) {
          throw new RangeError(
            `created_to must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdTo = query.created_to;
        q.created_to = createdTo;
      }
      if (createdFrom !== undefined && createdTo !== undefined && createdFrom >= createdTo) {
        throw new RangeError("created_from must be strictly less than created_to.");
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
    }

    const raw = await this.#executeSignedRequest("GET", "/v1/invoices", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError("Paymos listInvoices response must contain an items array.");
    }
    const items = raw.items.map((item) => this.#sanitizeAndVerifyInvoice(item));
    const nextCursor =
      typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : raw.next_cursor === null
          ? null
          : undefined;
    return Object.freeze({
      items: Object.freeze(items),
      ...(nextCursor !== undefined ? { next_cursor: nextCursor } : {}),
    });
  }

  /** Signed `POST /v1/invoices/{id}/cancel` (`pk_*`) with required `{"reason"}`. */
  async cancelInvoice(invoiceId: string, reason: string): Promise<PaymosInvoiceState> {
    this.#assertScope("payment", "cancelInvoice");
    const validId = assertValidInvoiceId(invoiceId);
    const validReason = assertValidCancelReason(reason);
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}/cancel`,
      undefined,
      { reason: validReason },
    );
    const invoice = this.#sanitizeAndVerifyInvoice(raw);
    if (invoice.invoice_id !== validId) {
      throw new RangeError("Upstream Paymos invoice_id did not match cancelled invoiceId.");
    }
    return invoice;
  }

  /** Signed `POST /v1/invoices/{id}/confirm-payment` (`pk_*`). */
  async confirmInvoicePayment(
    invoiceId: string,
    payload: ConfirmPaymosInvoicePaymentInput,
  ): Promise<PaymosInvoiceState> {
    this.#assertScope("payment", "confirmInvoicePayment");
    const validId = assertValidInvoiceId(invoiceId);
    if (!isPlainRecord(payload)) {
      throw new RangeError("confirmInvoicePayment payload must be a plain object.");
    }
    assertNoCredentialLeak(payload);
    assertNoNumericFinancialFields(payload);
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_CONFIRM_PAYMENT_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on POST /v1/invoices/{id}/confirm-payment; allowed fields are currency and network only.`,
        );
      }
    }
    const rawCurrency: unknown = payload.currency;
    const rawNetwork: unknown = payload.network;
    if (typeof rawCurrency !== "string" || !isPaymosCryptoAsset(rawCurrency)) {
      throw new RangeError(
        "confirmInvoicePayment currency must be a supported Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
      );
    }
    if (typeof rawNetwork !== "string" || !isPaymosDepositNetwork(rawNetwork)) {
      throw new RangeError(
        "confirmInvoicePayment network must be one of the 13 supported Paymos deposit networks.",
      );
    }
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}/confirm-payment`,
      undefined,
      { currency: rawCurrency, network: rawNetwork },
    );
    const invoice = this.#sanitizeAndVerifyInvoice(raw);
    if (invoice.invoice_id !== validId) {
      throw new RangeError("Upstream Paymos invoice_id did not match confirmed invoiceId.");
    }
    return invoice;
  }

  /** Signed `POST /v1/withdrawals` (`rk_*`; strictly 5 fields without `project_id`). */
  async createWithdrawal(input: CreatePaymosWithdrawalInput): Promise<PaymosWithdrawalRecord> {
    this.#assertScope("payout", "createWithdrawal");
    const body = validateCreateWithdrawalInput(input);
    const raw = await this.#executeSignedRequest("POST", "/v1/withdrawals", undefined, body);
    return normalizeWithdrawalRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/withdrawals/{id}` (`rk_*`). */
  async getWithdrawal(withdrawalId: string): Promise<PaymosWithdrawalRecord> {
    this.#assertScope("payout", "getWithdrawal");
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const raw = await this.#executeSignedRequest("GET", `/v1/withdrawals/${encoded}`);
    return normalizeWithdrawalRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/withdrawals` (`rk_*`; with `external_order_id` & without `currency`/`network`). */
  async listWithdrawals(query?: ListPaymosWithdrawalsQuery): Promise<ListPaymosWithdrawalsResult> {
    this.#assertScope("payout", "listWithdrawals");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listWithdrawals query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_WITHDRAWAL_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/withdrawals; allowed parameters are limit, cursor, status, external_order_id, created_from, and created_to (currency and network are not supported).`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosWithdrawalStatus,
          "withdrawal status",
        );
      }
      if (query.external_order_id !== undefined) {
        q.external_order_id = assertValidExternalOrderId(query.external_order_id, 200, false);
      }
      let createdFrom: number | undefined;
      if (query.created_from !== undefined) {
        if (!isValidListUnixSeconds(query.created_from)) {
          throw new RangeError(
            `created_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdFrom = query.created_from;
        q.created_from = createdFrom;
      }
      let createdTo: number | undefined;
      if (query.created_to !== undefined) {
        if (!isValidListUnixSeconds(query.created_to)) {
          throw new RangeError(
            `created_to must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdTo = query.created_to;
        q.created_to = createdTo;
      }
      if (createdFrom !== undefined && createdTo !== undefined && createdFrom >= createdTo) {
        throw new RangeError("created_from must be strictly less than created_to.");
      }
    }

    const raw = await this.#executeSignedRequest("GET", "/v1/withdrawals", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError("Paymos listWithdrawals response must contain an items array.");
    }
    const nextCursor =
      typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : null;
    return Object.freeze({
      items: Object.freeze(raw.items.map((item) => normalizeWithdrawalRecord(item, this.isTest))),
      next_cursor: nextCursor,
    });
  }

  /** Signed `POST /v1/withdrawals/{id}/cancel` (`rk_*`) with required `{"reason"}`. */
  async cancelWithdrawal(withdrawalId: string, reason: string): Promise<PaymosWithdrawalRecord> {
    this.#assertScope("payout", "cancelWithdrawal");
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const validReason = assertValidCancelReason(reason);
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/withdrawals/${encoded}/cancel`,
      undefined,
      { reason: validReason },
    );
    return normalizeWithdrawalRecord(raw, this.isTest);
  }

  /** Signed `POST /v1/refunds` (`pk_*`; `external_order_id <= 200`, no `wgt_` ban). */
  async createRefund(input: CreatePaymosRefundInput): Promise<PaymosRefundRecord> {
    this.#assertScope("payment", "createRefund");
    const body = validateCreateRefundInput(input);
    const raw = await this.#executeSignedRequest("POST", "/v1/refunds", undefined, body);
    return normalizeRefundRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/refunds/{id}` (`pk_*`). */
  async getRefund(refundId: string): Promise<PaymosRefundRecord> {
    this.#assertScope("payment", "getRefund");
    const encoded = encodePathSegment(refundId, "refund_id");
    const raw = await this.#executeSignedRequest("GET", `/v1/refunds/${encoded}`);
    return normalizeRefundRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/refunds` (`pk_*`; RFC 3339 `created_from`/`created_to`). */
  async listRefunds(query?: ListPaymosRefundsQuery): Promise<ListPaymosRefundsResult> {
    this.#assertScope("payment", "listRefunds");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listRefunds query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_REFUND_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/refunds; allowed parameters are limit, cursor, invoice_id, status, created_from, and created_to.`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.invoice_id !== undefined) {
        q.invoice_id = assertValidInvoiceId(query.invoice_id);
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosWithdrawalStatus,
          "refund status",
        );
      }
      let createdFromMs: number | undefined;
      if (query.created_from !== undefined) {
        createdFromMs = parseStrictRfc3339Millis(query.created_from, "created_from");
        q.created_from = query.created_from as string;
      }
      let createdToMs: number | undefined;
      if (query.created_to !== undefined) {
        createdToMs = parseStrictRfc3339Millis(query.created_to, "created_to");
        q.created_to = query.created_to as string;
      }
      if (createdFromMs !== undefined && createdToMs !== undefined && createdFromMs >= createdToMs) {
        throw new RangeError("created_from must be strictly earlier than created_to.");
      }
    }

    const raw = await this.#executeSignedRequest("GET", "/v1/refunds", q);
    const arr = Array.isArray(raw)
      ? raw
      : isPlainRecord(raw) && Array.isArray(raw.items)
        ? raw.items
        : null;
    if (arr === null) {
      throw new RangeError("Paymos listRefunds response must contain an items array.");
    }
    const nextCursor =
      isPlainRecord(raw) && typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : null;
    return Object.freeze({
      items: Object.freeze(arr.map((item) => normalizeRefundRecord(item, this.isTest))),
      next_cursor: nextCursor,
    });
  }

  /** Signed `POST /v1/payment-channels` (`pk_*`; `{ project_id, external_id }`). */
  async createPaymentChannel(
    input: CreatePaymosPaymentChannelInput,
  ): Promise<PaymosPaymentChannelRecord> {
    this.#assertScope("payment", "createPaymentChannel");
    const body = validateCreatePaymentChannelInput(input, this.#defaultProjectId);
    const raw = await this.#executeSignedRequest("POST", "/v1/payment-channels", undefined, body);
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/payment-channels/{id}` (`pk_*`). */
  async getPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord> {
    this.#assertScope("payment", "getPaymentChannel");
    const encoded = encodePathSegment(channelId, "channel_id");
    const raw = await this.#executeSignedRequest("GET", `/v1/payment-channels/${encoded}`);
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/payment-channels` (`pk_*`). */
  async listPaymentChannels(
    query?: ListPaymosPaymentChannelsQuery,
  ): Promise<ListPaymosPaymentChannelsResult> {
    this.#assertScope("payment", "listPaymentChannels");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listPaymentChannels query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_PAYMENT_CHANNEL_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/payment-channels; allowed parameters are limit, cursor, status, external_id, and project_id.`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosPaymentChannelStatus,
          "payment channel status",
        );
      }
      if (query.external_id !== undefined) {
        q.external_id = assertValidExternalId(query.external_id, 128);
      }
      if (query.project_id !== undefined) {
        q.project_id = assertValidProjectId(query.project_id);
      }
    }

    const raw = await this.#executeSignedRequest("GET", "/v1/payment-channels", q);
    const arr = Array.isArray(raw)
      ? raw
      : isPlainRecord(raw) && Array.isArray(raw.items)
        ? raw.items
        : null;
    if (arr === null) {
      throw new RangeError("Paymos listPaymentChannels response must contain an items array.");
    }
    const nextCursor =
      isPlainRecord(raw) && typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : null;
    return Object.freeze({
      items: Object.freeze(arr.map((item) => normalizePaymentChannelRecord(item, this.isTest))),
      next_cursor: nextCursor,
    });
  }

  /** Signed `POST /v1/payment-channels/{id}/block` (`pk_*`, empty body). */
  async blockPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord> {
    this.#assertScope("payment", "blockPaymentChannel");
    const encoded = encodePathSegment(channelId, "channel_id");
    const raw = await this.#executeSignedRequest("POST", `/v1/payment-channels/${encoded}/block`);
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `POST /v1/payment-channels/{id}/unblock` (`pk_*`, empty body). */
  async unblockPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord> {
    this.#assertScope("payment", "unblockPaymentChannel");
    const encoded = encodePathSegment(channelId, "channel_id");
    const raw = await this.#executeSignedRequest("POST", `/v1/payment-channels/${encoded}/unblock`);
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/payment-channel-deposits/{id}` (`pk_*`). */
  async getPaymentChannelDeposit(depositId: string): Promise<PaymosPaymentChannelDepositRecord> {
    this.#assertScope("payment", "getPaymentChannelDeposit");
    const encoded = encodePathSegment(depositId, "deposit_id");
    const raw = await this.#executeSignedRequest("GET", `/v1/payment-channel-deposits/${encoded}`);
    return normalizePaymentChannelDepositRecord(raw, this.isTest);
  }

  /**
   * Signed `GET /v1/payment-channel-deposits` (`pk_*`):
   * - Closed query `[limit, cursor, project_id, payment_channel_id, confirmed_from]`
   * - Binds `confirmed_from` across paginated `next_cursor` calls
   * - Requires non-null `next_cursor` and preserves paired `blocked` metadata
   */
  async listPaymentChannelDeposits(
    query: ListPaymosPaymentChannelDepositsQuery = {},
  ): Promise<ListPaymosPaymentChannelDepositsResult> {
    this.#assertScope("payment", "listPaymentChannelDeposits");
    if (!isPlainRecord(query)) {
      throw new RangeError("listPaymentChannelDeposits query must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(query)) {
      if (!ALLOWED_DEPOSIT_LIST_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported query parameter "${key}" on GET /v1/payment-channel-deposits; allowed parameters are limit, cursor, project_id, payment_channel_id, and confirmed_from.`,
        );
      }
    }

    const q: Record<string, string | number> = {};
    let boundConfirmedFrom: unknown = query.confirmed_from;
    let projectId: string | undefined;
    let paymentChannelId: string | undefined;
    let limitVal: number | undefined;

    if (query.cursor !== undefined) {
      const cleanCursor = assertCleanOptionalId(query.cursor, "cursor", 1_024)!;
      q.cursor = cleanCursor;
      if (this.#depositCursorBindings.has(cleanCursor)) {
        const expectedFrom = this.#depositCursorBindings.get(cleanCursor);
        if (boundConfirmedFrom === undefined && expectedFrom !== undefined) {
          boundConfirmedFrom = expectedFrom;
        } else if (boundConfirmedFrom !== expectedFrom) {
          throw new RangeError(
            "Payment channel deposit cursor was issued with a different confirmed_from bound; confirmed_from MUST remain identical across paginated requests.",
          );
        }
      }
    }

    let validatedConfirmedFrom: number | undefined;
    if (boundConfirmedFrom !== undefined) {
      if (!isValidListUnixSeconds(boundConfirmedFrom)) {
        throw new RangeError(
          `confirmed_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
        );
      }
      validatedConfirmedFrom = boundConfirmedFrom;
      q.confirmed_from = validatedConfirmedFrom;
    }

    if (query.project_id !== undefined) {
      projectId = assertValidProjectId(query.project_id);
      q.project_id = projectId;
    }

    if (query.payment_channel_id !== undefined) {
      paymentChannelId = assertCleanOptionalId(
        query.payment_channel_id,
        "payment_channel_id",
        128,
      )!;
      q.payment_channel_id = paymentChannelId;
    }

    if (query.limit !== undefined) {
      if (
        typeof query.limit !== "number" ||
        !Number.isSafeInteger(query.limit) ||
        query.limit < 1 ||
        query.limit > 100
      ) {
        throw new RangeError("limit must be an integer between 1 and 100.");
      }
      limitVal = query.limit;
      q.limit = limitVal;
    }

    const raw = await this.#executeSignedRequest("GET", "/v1/payment-channel-deposits", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError(
        "Paymos listPaymentChannelDeposits response must contain an items array.",
      );
    }
    if (typeof raw.next_cursor !== "string" || raw.next_cursor.length === 0) {
      throw new RangeError(
        "Paymos listPaymentChannelDeposits response must include a non-null, non-empty next_cursor.",
      );
    }
    const nextCursor = assertCleanWireString(raw.next_cursor, "next_cursor", 1_024);

    if (this.#depositCursorBindings.size >= MAX_CURSOR_BINDINGS) {
      const oldest = this.#depositCursorBindings.keys().next().value;
      if (oldest !== undefined) this.#depositCursorBindings.delete(oldest);
    }
    this.#depositCursorBindings.set(nextCursor, validatedConfirmedFrom);

    let blocked: PaymosPaymentChannelDepositFeedBlockage | undefined;
    if (raw.blocked !== undefined && raw.blocked !== null) {
      if (!isPlainRecord(raw.blocked)) {
        throw new RangeError("Paymos deposit feed blocked field must be an object.");
      }
      blocked = Object.freeze({
        deposit_id: assertCleanWireString(raw.blocked.deposit_id, "blocked.deposit_id", 128),
        reason: assertCleanWireString(raw.blocked.reason, "blocked.reason", 64),
      });
    }

    const items = Object.freeze(
      raw.items.map((item) => normalizePaymentChannelDepositRecord(item, this.isTest)),
    );

    const nextQuery = (overrideLimit?: number): ListPaymosPaymentChannelDepositsQuery =>
      Object.freeze({
        cursor: nextCursor,
        ...(validatedConfirmedFrom !== undefined ? { confirmed_from: validatedConfirmedFrom } : {}),
        ...(projectId !== undefined ? { project_id: projectId } : {}),
        ...(paymentChannelId !== undefined ? { payment_channel_id: paymentChannelId } : {}),
        ...(overrideLimit !== undefined
          ? { limit: overrideLimit }
          : limitVal !== undefined
            ? { limit: limitVal }
            : {}),
      });

    return Object.freeze({
      items,
      next_cursor: nextCursor,
      ...(validatedConfirmedFrom !== undefined ? { confirmed_from: validatedConfirmedFrom } : {}),
      ...(blocked !== undefined ? { blocked } : {}),
      nextQuery,
    });
  }

  /** Sandbox-only `POST /v1/sandbox/invoices/{id}/simulate-payment` (`pk_test_*`). */
  async simulateSandboxInvoicePayment(
    invoiceId: string,
    payload: SimulatePaymosInvoicePaymentInput,
  ): Promise<PaymosInvoiceState> {
    this.#assertScope("payment", "simulateSandboxInvoicePayment");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (pk_test_*).");
    }
    const validId = assertValidInvoiceId(invoiceId);
    if (!isPlainRecord(payload)) {
      throw new RangeError("simulateSandboxInvoicePayment payload must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_SIMULATE_INVOICE_FIELDS.has(key)) {
        throw new RangeError(`Unsupported field "${key}" on sandbox invoice simulation.`);
      }
    }
    if (typeof payload.stage !== "string" || !SANDBOX_INVOICE_SIMULATE_STAGES.has(payload.stage)) {
      throw new RangeError('stage must be "paid", "overpaid", "underpay", or "cancel".');
    }
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/sandbox/invoices/${encodePathSegment(validId, "invoice_id")}/simulate-payment`,
      undefined,
      { stage: payload.stage },
    );
    return this.#sanitizeAndVerifyInvoice(raw);
  }

  /** Sandbox-only `POST /v1/sandbox/withdrawals/{id}/simulate-completion` (`rk_test_*`). */
  async simulateSandboxWithdrawalCompletion(
    withdrawalId: string,
  ): Promise<PaymosWithdrawalRecord> {
    this.#assertScope("payout", "simulateSandboxWithdrawalCompletion");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (rk_test_*).");
    }
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/sandbox/withdrawals/${encoded}/simulate-completion`,
    );
    return normalizeWithdrawalRecord(raw, true);
  }

  /** Sandbox-only `POST /v1/sandbox/refunds/{id}/simulate` (`pk_test_*`). */
  async simulateSandboxRefund(
    refundId: string,
    status: "completed" | "failed" | "cancelled",
  ): Promise<PaymosRefundRecord> {
    this.#assertScope("payment", "simulateSandboxRefund");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (pk_test_*).");
    }
    if (!SANDBOX_REFUND_STATUSES.has(status)) {
      throw new RangeError('Sandbox refund status must be "completed", "failed", or "cancelled".');
    }
    const encoded = encodePathSegment(refundId, "refund_id");
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/sandbox/refunds/${encoded}/simulate`,
      undefined,
      { status },
    );
    return normalizeRefundRecord(raw, true);
  }

  /** Sandbox-only `POST /v1/sandbox/payment-channels/{id}/simulate-deposit` (`pk_test_*`). */
  async simulateSandboxPaymentChannelDeposit(
    paymentChannelId: string,
    payload: SimulatePaymosPaymentChannelDepositInput,
  ): Promise<PaymosPaymentChannelDepositRecord> {
    this.#assertScope("payment", "simulateSandboxPaymentChannelDeposit");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (pk_test_*).");
    }
    const encodedId = encodePathSegment(paymentChannelId, "payment_channel_id");
    if (!isPlainRecord(payload)) {
      throw new RangeError("simulateSandboxPaymentChannelDeposit payload must be a plain object.");
    }
    assertNoCredentialLeak(payload);
    assertNoNumericFinancialFields(payload);
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_SIMULATE_DEPOSIT_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on sandbox payment-channel deposit simulation.`,
        );
      }
    }
    if (!isCanonicalPositiveDecimal18(payload.amount)) {
      throw new RangeError(
        "simulateSandboxPaymentChannelDeposit amount must be a positive canonical decimal string.",
      );
    }
    if (typeof payload.currency !== "string" || !isPaymosCryptoAsset(payload.currency)) {
      throw new RangeError(
        "simulateSandboxPaymentChannelDeposit currency must be a supported Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
      );
    }
    if (typeof payload.network !== "string" || !isPaymosPaymentChannelNetwork(payload.network)) {
      throw new RangeError(
        "simulateSandboxPaymentChannelDeposit network must be one of the 11 supported Paymos payment-channel networks (NEAR and SUI are deposit-only).",
      );
    }
    const body: Record<string, unknown> = {
      amount: payload.amount,
      currency: payload.currency,
      network: payload.network,
    };
    if (payload.stage !== undefined) {
      if (typeof payload.stage !== "string" || !SANDBOX_DEPOSIT_SIMULATE_STAGES.has(payload.stage)) {
        throw new RangeError('stage must be "confirming", "reorged", or "confirmed".');
      }
      body.stage = payload.stage;
    }
    const raw = await this.#executeSignedRequest(
      "POST",
      `/v1/sandbox/payment-channels/${encodedId}/simulate-deposit`,
      undefined,
      body,
    );
    return normalizePaymentChannelDepositRecord(raw, true);
  }
}

export function createPaymosBffServerClient(
  options: PaymosBffServerClientOptions,
): PaymosBffServerClient {
  return new PaymosBffServerClient(options);
}
