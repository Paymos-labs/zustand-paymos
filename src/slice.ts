/**
 * Framework-agnostic Zustand v4/v5 `createPaymosInvoiceSlice` and pure selectors
 * for managing Paymos invoices in browser and SSR stores.
 *
 * 100% browser-safe and Node.js-safe (zero `node:*`, `Buffer`, or `process` imports;
 * zero runtime dependencies).
 *
 * Security & Domain invariants:
 * - Invoices are strictly keyed by `<live|test>:<invoice_id>` so sandbox and live
 *   invoices NEVER collide.
 * - Refuses Paymos API keys, signing secrets, webhook secrets, or direct calls to
 *   `api.paymos.io`, `checkout.paymos.io`, `pay.paymos.io`, or `app.paymos.io`.
 * - BFF fetch defaults to `same-origin` (`credentials: "same-origin"`), rejects
 *   cross-origin BFF URLs unless explicitly opted in (and switches to `credentials: "omit"`
 *   for cross-origin to prevent credential leakage), caps response reads at `<= 1 MiB`,
 *   disables redirects (`redirect: "manual"`), and scrubs RFC 9457 Problem Details into
 *   clean serializable `PaymosStoreError` state.
 * - Built-in client-side request validation matching Paymos domain canon (45 fiats,
 *   4 stablecoins 2dp, gold-backed XAUT 6dp, 13 deposit networks, fiat+network ban,
 *   `external_order_id` 1..128 with case-sensitive `wgt_` ban allowing `WGT_*`,
 *   strict int `customer_fee_percent` 0..100, `client_id <= 200`, `products[]` 1..50,
 *   cancel `reason` 1..500 UTF-16 code units).
 */

import { MAX_PAYLOAD_BYTES } from "./catalog.js";
import { validateCheckoutUrl } from "./checkoutUrl.js";
import {
  parseRetryAfterSeconds,
  parseStrictJsonObject,
  PaymosBrowserCredentialError,
  PaymosHttpError,
  toPaymosStoreError,
} from "./problemDetails.js";
import {
  assertValidCancelReason,
  assertValidInvoiceId,
  assertValidProjectId,
  formatInvoicePartitionKey,
  parseInvoicePartitionKey,
  reconcilePaymosInvoiceState,
  reconcilePaymosInvoiceWebhook,
  sanitizePaymosInvoiceState,
  validateCreateInvoiceInput,
} from "./reconcile.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  toAsciiLowerCase,
} from "./redactor.js";
import type {
  CreatePaymosInvoiceInput,
  PaymosInvoiceSlice,
  PaymosInvoiceSliceState,
  PaymosInvoiceState,
  PaymosReconcileInvoiceResult,
  PaymosReconcileWebhookEnvelope,
} from "./types.js";
import type { ZustandStateCreator } from "./zustandTypes.js";

export type BrowserFetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface PaymosInvoiceSliceEndpoints {
  readonly createInvoice?: string | undefined;
  readonly getInvoice?: ((invoiceId: string) => string) | undefined;
  readonly cancelInvoice?: ((invoiceId: string) => string) | undefined;
}

export interface CreatePaymosInvoiceSliceOptions {
  /**
   * Merchant BFF base URL or same-origin path prefix (default: `"/api/paymos"`).
   * Must NEVER point to `api.paymos.io`, `checkout.paymos.io`, `pay.paymos.io`,
   * or `app.paymos.io`.
   */
  readonly bffBaseUrl?: string | undefined;
  /** Optional default Paymos `prj_*` project ID supplied when omitted on `createInvoice`. */
  readonly defaultProjectId?: string | undefined;
  /** Optional custom BFF endpoint path builders (relative to `bffBaseUrl`). */
  readonly endpoints?: PaymosInvoiceSliceEndpoints | undefined;
  /** Optional custom Fetch implementation (defaults to `globalThis.fetch`). */
  readonly fetch?: BrowserFetchLike | undefined;
  /**
   * Optional explicit current browser origin (defaults to `globalThis.location?.origin`).
   * Used to enforce the `same-origin` BFF guard when `bffBaseUrl` is an absolute URL.
   */
  readonly appOrigin?: string | undefined;
  /**
   * Explicitly allows calling a cross-origin merchant BFF URL (defaults to `false`).
   * Even when `true`, `credentials` is downgraded to `"omit"` so cookies never leak cross-origin.
   */
  readonly allowCrossOriginBff?: boolean | undefined;
  /** Optional non-credential extra headers sent to your BFF (e.g., CSRF token header). */
  readonly headers?:
    | Readonly<Record<string, string>>
    | (() => Readonly<Record<string, string>> | Promise<Readonly<Record<string, string>>>)
    | undefined;
  /** Maximum BFF response body bytes (default & cap: `1 MiB`). */
  readonly maxResponseBytes?: number | undefined;
  /** Request timeout in milliseconds (default: `15000`, range `1000..60000`). */
  readonly timeoutMs?: number | undefined;
  /** Optional clock returning Unix seconds for `lastSyncedAt` (defaults to `Math.floor(Date.now() / 1000)`). */
  readonly nowSeconds?: (() => number) | undefined;
}

const DEFAULT_BFF_BASE_URL = "/api/paymos";
const DEFAULT_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 60_000;
const CONTENT_LENGTH_DIGITS_RE = /^(?:0|[1-9]\d*)$/;
const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;

const FORBIDDEN_DIRECT_PAYMOS_HOSTS: ReadonlySet<string> = new Set([
  "paymos.io",
  "api.paymos.io",
  "checkout.paymos.io",
  "pay.paymos.io",
  "app.paymos.io",
]);

const FORBIDDEN_SLICE_OPTION_KEYS: ReadonlySet<string> = new Set([
  "apikey",
  "api_key",
  "apisecret",
  "api_secret",
  "secret",
  "paymentkey",
  "payment_key",
  "paymentsecret",
  "payment_secret",
  "payoutkey",
  "payout_key",
  "payoutsecret",
  "payout_secret",
  "webhooksecret",
  "webhook_secret",
  "authorization",
]);

const FORBIDDEN_BROWSER_HEADER_NAMES: ReadonlySet<string> = new Set([
  "authorization",
  "proxy-authorization",
  "x-webhook-signature",
  "x-request-timestamp",
  "cookie",
  "host",
]);

function assertNoForbiddenBrowserOptions(options: Record<string, unknown>): void {
  for (const key of Object.getOwnPropertyNames(options)) {
    const lower = toAsciiLowerCase(key);
    if (FORBIDDEN_SLICE_OPTION_KEYS.has(lower) && options[key] !== undefined) {
      throw new PaymosBrowserCredentialError();
    }
    const val = options[key];
    if (typeof val === "string" && containsAnchoredSecretPrefix(val)) {
      throw new PaymosBrowserCredentialError();
    }
  }
}

function isLoopbackHostname(hostname: string): boolean {
  const lower = toAsciiLowerCase(hostname);
  if (lower === "localhost" || lower === "::1" || lower === "[::1]") {
    return true;
  }
  return /^127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(lower);
}

function getRuntimeLocationOrigin(explicitOrigin?: string): string | undefined {
  if (explicitOrigin !== undefined) {
    if (typeof explicitOrigin !== "string" || explicitOrigin.length === 0) {
      throw new RangeError("appOrigin must be a valid http(s) origin.");
    }
    let parsed: URL;
    try {
      parsed = new URL(explicitOrigin);
    } catch {
      throw new RangeError("appOrigin must be a valid http(s) origin.");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new RangeError("appOrigin must be a valid http(s) origin.");
    }
    return parsed.origin;
  }
  const loc = (globalThis as { location?: { origin?: unknown } }).location;
  if (loc && typeof loc.origin === "string" && loc.origin !== "null" && loc.origin.length > 0) {
    return loc.origin;
  }
  return undefined;
}

interface NormalizedBffTarget {
  readonly baseUrl: string;
  readonly isCrossOrigin: boolean;
}

function normalizeBffBaseUrl(
  rawUrl: string | undefined,
  allowCrossOriginBff: boolean,
  appOrigin?: string,
): NormalizedBffTarget {
  const chosen = rawUrl === undefined ? DEFAULT_BFF_BASE_URL : rawUrl;
  if (
    typeof chosen !== "string" ||
    chosen.length === 0 ||
    chosen.length > 2_048 ||
    !PRINTABLE_ASCII_RE.test(chosen) ||
    containsControlChar(chosen) ||
    containsLoneSurrogate(chosen) ||
    chosen.includes("?") ||
    chosen.includes("#") ||
    chosen.includes("\\") ||
    chosen.includes("@") ||
    containsAnchoredSecretPrefix(chosen)
  ) {
    throw new RangeError(
      'bffBaseUrl must be a clean same-origin path (e.g. "/api/paymos") or valid https:// BFF origin without credentials.',
    );
  }

  // [R2-L1] Eagerly validate explicit appOrigin even when bffBaseUrl is relative.
  if (appOrigin !== undefined) {
    getRuntimeLocationOrigin(appOrigin);
  }

  if (chosen.startsWith("/")) {
    if (chosen.startsWith("//") || chosen.includes("..")) {
      throw new RangeError('Relative bffBaseUrl must not start with "//" or contain "..".');
    }
    const trimmed = chosen.length > 1 && chosen.endsWith("/") ? chosen.slice(0, -1) : chosen;
    return { baseUrl: trimmed === "/" ? "" : trimmed, isCrossOrigin: false };
  }

  let parsed: URL;
  try {
    parsed = new URL(chosen);
  } catch {
    throw new RangeError("bffBaseUrl must be a valid relative path or http(s) URL.");
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new RangeError("bffBaseUrl must use http:// or https://.");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new PaymosBrowserCredentialError(
      "bffBaseUrl must never include embedded credentials or URL userinfo.",
    );
  }

  const hostLower = toAsciiLowerCase(parsed.hostname);
  if (FORBIDDEN_DIRECT_PAYMOS_HOSTS.has(hostLower) || hostLower.endsWith(".paymos.io")) {
    throw new PaymosBrowserCredentialError(
      `Direct browser requests to "${parsed.hostname}" are forbidden; route Paymos API calls through your own server BFF.`,
    );
  }

  const currentOrigin = getRuntimeLocationOrigin(appOrigin);
  const isCrossOrigin = currentOrigin !== undefined ? parsed.origin !== currentOrigin : true;

  if (isCrossOrigin && !allowCrossOriginBff) {
    throw new PaymosBrowserCredentialError(
      `Cross-origin BFF URL "${parsed.origin}" is blocked by default to prevent credential leaks; use a same-origin path (e.g. "/api/paymos") or explicitly set allowCrossOriginBff: true.`,
    );
  }
  if (isCrossOrigin && parsed.protocol !== "https:" && !isLoopbackHostname(parsed.hostname)) {
    throw new RangeError(
      "Cross-origin bffBaseUrl must use https:// (or http:// only for loopback hosts).",
    );
  }

  const cleanedPath =
    parsed.pathname.length > 1 && parsed.pathname.endsWith("/")
      ? parsed.pathname.slice(0, -1)
      : parsed.pathname === "/"
        ? ""
        : parsed.pathname;

  return {
    baseUrl: `${parsed.origin}${cleanedPath}`,
    isCrossOrigin,
  };
}

function concatUint8Arrays(chunks: readonly Uint8Array[], totalLen: number): Uint8Array {
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function readBoundedBrowserResponse(
  response: Response,
  maxBytes: number,
  options?: {
    readonly signal?: AbortSignal | undefined;
    readonly onReader?: ((reader: ReadableStreamDefaultReader<Uint8Array> | undefined) => void) | undefined;
    readonly isTimedOut?: (() => boolean) | undefined;
  },
): Promise<
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" | "timeout" }
> {
  const signal = options?.signal;
  const isTimedOut = options?.isTimedOut;
  const checkTimedOut = (): boolean => Boolean(isTimedOut?.() || signal?.aborted);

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
      options?.onReader?.(reader);
      const chunks: Uint8Array[] = [];
      let total = 0;

      let abortReject: (() => void) | undefined;
      const abortPromise = signal
        ? new Promise<never>((_resolve, reject) => {
            const onAbort = (): void => {
              void reader.cancel().catch(() => {});
              reject(new Error("BFF_TIMEOUT"));
            };
            if (signal.aborted) {
              onAbort();
              return;
            }
            signal.addEventListener("abort", onAbort, { once: true });
            abortReject = () => signal.removeEventListener("abort", onAbort);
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
        abortReject?.();
        options?.onReader?.(undefined);
        try {
          reader.releaseLock();
        } catch {
          // Reader may already be cancelled/released on timeout.
        }
      }
      if (checkTimedOut()) {
        return { ok: false, reason: "timeout" };
      }
      return { ok: true, bytes: concatUint8Arrays(chunks, total) };
    }

    let ab: ArrayBuffer;
    if (signal) {
      let cleanup: (() => void) | undefined;
      const abortPromise = new Promise<never>((_resolve, reject) => {
        const onAbort = (): void => reject(new Error("BFF_TIMEOUT"));
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
        cleanup = () => signal.removeEventListener("abort", onAbort);
      });
      try {
        ab = await Promise.race([response.arrayBuffer(), abortPromise]);
      } finally {
        cleanup?.();
      }
    } else {
      ab = await response.arrayBuffer();
    }
    if (checkTimedOut()) {
      return { ok: false, reason: "timeout" };
    }
    if (ab.byteLength > maxBytes) {
      return { ok: false, reason: "payload_too_large" };
    }
    return { ok: true, bytes: new Uint8Array(ab) };
  } catch {
    return { ok: false, reason: checkTimedOut() ? "timeout" : "stream_error" };
  }
}

function sanitizeCustomBrowserHeaders(
  rawHeaders: Readonly<Record<string, string>> | undefined,
): Record<string, string> {
  const safe: Record<string, string> = {};
  if (!rawHeaders || typeof rawHeaders !== "object") return safe;
  for (const key of Object.keys(rawHeaders)) {
    const lower = toAsciiLowerCase(key);
    if (FORBIDDEN_BROWSER_HEADER_NAMES.has(lower)) {
      throw new PaymosBrowserCredentialError(
        `Header "${key}" is forbidden in browser BFF requests; keep Paymos credentials strictly on the server.`,
      );
    }
    const val = rawHeaders[key];
    if (typeof val !== "string" || containsControlChar(val) || containsLoneSurrogate(val)) {
      throw new RangeError(`Invalid custom BFF header value for "${key}".`);
    }
    if (containsAnchoredSecretPrefix(val)) {
      throw new PaymosBrowserCredentialError(
        `Header "${key}" must not contain Paymos credential prefixes in browser requests.`,
      );
    }
    safe[key] = val;
  }
  return safe;
}

function buildInitialSliceState(): PaymosInvoiceSliceState {
  return {
    invoices: Object.freeze({}),
    activeInvoiceKey: null,
    loading: false,
    pendingOperation: null,
    error: null,
    lastSyncedAt: null,
  };
}

const SAME_ORIGIN_SENTINEL = "https://same-origin.invalid";

function resolveSliceUrl(baseUrl: string, path: string): string {
  if (
    typeof path !== "string" ||
    path.length === 0 ||
    path.length > 2_048 ||
    !path.startsWith("/") ||
    path.startsWith("//") ||
    path.includes("..") ||
    path.includes("\\") ||
    path.includes("?") ||
    path.includes("#") ||
    path.includes("@") ||
    !PRINTABLE_ASCII_RE.test(path) ||
    containsControlChar(path) ||
    containsLoneSurrogate(path) ||
    containsAnchoredSecretPrefix(path)
  ) {
    throw new RangeError("BFF endpoint path must be a clean relative path starting with '/'.");
  }
  const resolved = `${baseUrl}${path}`;
  const isRelativeBase = baseUrl === "" || baseUrl.startsWith("/");
  if (isRelativeBase) {
    let parsed: URL;
    try {
      parsed = new URL(resolved, SAME_ORIGIN_SENTINEL);
    } catch {
      throw new RangeError("BFF endpoint path resolves to an invalid URL.");
    }
    if (parsed.origin !== SAME_ORIGIN_SENTINEL) {
      throw new RangeError("BFF endpoint path must stay on the same origin.");
    }
  } else {
    let parsedBase: URL;
    let parsedResolved: URL;
    try {
      parsedBase = new URL(baseUrl);
      parsedResolved = new URL(resolved);
    } catch {
      throw new RangeError("BFF endpoint path resolves to an invalid URL.");
    }
    if (parsedResolved.origin !== parsedBase.origin) {
      throw new RangeError("BFF endpoint path must stay on the configured BFF origin.");
    }
  }
  return resolved;
}

/**
 * Creates a framework-agnostic Zustand v4/v5 `StateCreator` slice managing Paymos
 * invoices keyed by `<live|test>:<invoice_id>`, monotonic reconciliation, client-side
 * Paymos domain validation, and safe same-origin BFF fetch actions.
 */
export function createPaymosInvoiceSlice<TStore extends PaymosInvoiceSlice = PaymosInvoiceSlice>(
  options: CreatePaymosInvoiceSliceOptions = {},
): ZustandStateCreator<PaymosInvoiceSlice, TStore> {
  if (options === null || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("createPaymosInvoiceSlice options must be a plain object.");
  }

  assertNoForbiddenBrowserOptions(options as Record<string, unknown>);

  const allowCrossOriginBff = options.allowCrossOriginBff === true;
  const bffTarget = normalizeBffBaseUrl(options.bffBaseUrl, allowCrossOriginBff, options.appOrigin);
  const defaultProjectId =
    options.defaultProjectId !== undefined
      ? assertValidProjectId(options.defaultProjectId)
      : undefined;

  const maxResponseBytes = options.maxResponseBytes ?? MAX_PAYLOAD_BYTES;
  if (
    !Number.isSafeInteger(maxResponseBytes) ||
    maxResponseBytes < 1 ||
    maxResponseBytes > MAX_PAYLOAD_BYTES
  ) {
    throw new RangeError(`maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }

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

  const nowSecondsFn = options.nowSeconds ?? (() => Math.floor(Date.now() / 1_000));
  if (typeof nowSecondsFn !== "function") {
    throw new RangeError("nowSeconds must be a function.");
  }

  if (
    options.endpoints !== undefined &&
    (options.endpoints === null || typeof options.endpoints !== "object" || Array.isArray(options.endpoints))
  ) {
    throw new RangeError("endpoints must be a plain object.");
  }
  const endpoints = options.endpoints ?? {};
  const createPath = endpoints.createInvoice ?? "/v1/invoices";
  if (endpoints.getInvoice !== undefined && typeof endpoints.getInvoice !== "function") {
    throw new RangeError("endpoints.getInvoice must be a function.");
  }
  if (endpoints.cancelInvoice !== undefined && typeof endpoints.cancelInvoice !== "function") {
    throw new RangeError("endpoints.cancelInvoice must be a function.");
  }
  const getPathFn = endpoints.getInvoice ?? ((id: string) => `/v1/invoices/${encodeURIComponent(id)}`);
  const cancelPathFn =
    endpoints.cancelInvoice ?? ((id: string) => `/v1/invoices/${encodeURIComponent(id)}/cancel`);

  // Eagerly validate endpoint builders against bffTarget so unsafe relative paths (e.g. "/\\evil.com") fail immediately.
  resolveSliceUrl(bffTarget.baseUrl, createPath);
  resolveSliceUrl(bffTarget.baseUrl, getPathFn("inv_probe_001"));
  resolveSliceUrl(bffTarget.baseUrl, cancelPathFn("inv_probe_001"));

  const fetchOption = options.fetch;
  const headersOption = options.headers;

  return (set, get) => {
    let resetEpoch = 0;
    let keyMutationSeq = 0;
    const keyEpochs = new Map<string, number>();
    const activeOps = new Map<symbol, "create" | "refresh" | "cancel">();

    const bumpKeyEpoch = (key: string): void => {
      keyMutationSeq += 1;
      keyEpochs.set(key, keyMutationSeq);
    };

    const currentPendingOp = (): "create" | "refresh" | "cancel" | null => {
      let last: "create" | "refresh" | "cancel" | null = null;
      for (const op of activeOps.values()) {
        last = op;
      }
      return last;
    };

    const beginRequest = (op: "create" | "refresh" | "cancel"): { token: symbol; epoch: number } => {
      const token = Symbol(op);
      activeOps.set(token, op);
      set(
        {
          loading: true,
          pendingOperation: op,
          error: null,
        } as Partial<TStore>,
      );
      return { token, epoch: resetEpoch };
    };

    const endRequestLoadingState = (token: symbol, epoch: number): boolean => {
      if (epoch !== resetEpoch) {
        return false;
      }
      activeOps.delete(token);
      return true;
    };

    const resolveFetch = (): BrowserFetchLike => {
      const fn =
        fetchOption ??
        (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
      if (!fn) {
        throw new RangeError(
          "No global fetch implementation available; provide options.fetch to createPaymosInvoiceSlice.",
        );
      }
      return fn;
    };

    const executeBffJson = async (
      method: "GET" | "POST",
      endpointPath: string,
      body?: Readonly<Record<string, unknown>>,
    ): Promise<Record<string, unknown>> => {
      const fetchFn = resolveFetch();
      const url = resolveSliceUrl(bffTarget.baseUrl, endpointPath);
      const rawCustomHeaders =
        typeof headersOption === "function" ? await headersOption() : headersOption;
      const customHeaders = sanitizeCustomBrowserHeaders(rawCustomHeaders);
      const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;

      const reqHeaders: Record<string, string> = {
        ...customHeaders,
        Accept: "application/json, application/problem+json",
        ...(serializedBody !== undefined
          ? { "Content-Type": "application/json; charset=utf-8" }
          : {}),
      };

      const controller = typeof AbortController !== "undefined" ? new AbortController() : undefined;
      let timedOut = false;
      let activeReader: ReadableStreamDefaultReader<Uint8Array> | undefined;
      const timer = setTimeout(() => {
        timedOut = true;
        controller?.abort();
        if (activeReader) {
          void activeReader.cancel().catch(() => {});
        }
      }, timeoutMs);

      let res: Response;
      let bounded:
        | { readonly ok: true; readonly bytes: Uint8Array }
        | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" | "timeout" };
      try {
        try {
          const init: RequestInit = {
            method,
            headers: reqHeaders,
            credentials: bffTarget.isCrossOrigin ? "omit" : "same-origin",
            redirect: "manual",
            ...(controller ? { signal: controller.signal } : {}),
            ...(serializedBody !== undefined ? { body: serializedBody } : {}),
          };
          res = await fetchFn(url, init);
        } catch {
          throw PaymosHttpError.fromProblemInput({
            status: 502,
            code: "bff_unreachable",
            title: "Bad Gateway",
            detail: "Paymos BFF request failed or timed out.",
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
            code: "bff_redirect_forbidden",
            title: "Bad Gateway",
            detail: "Paymos BFF returned an unexpected HTTP redirect.",
          });
        }

        bounded = await readBoundedBrowserResponse(res, maxResponseBytes, {
          signal: controller?.signal,
          onReader: (reader) => {
            activeReader = reader;
          },
          isTimedOut: () => timedOut,
        });
      } finally {
        clearTimeout(timer);
      }

      if (!bounded.ok) {
        if (bounded.reason === "timeout") {
          throw PaymosHttpError.fromProblemInput({
            status: 504,
            code: "bff_timeout",
            title: "Gateway Timeout",
            detail: "Paymos BFF response body timed out.",
          });
        }
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code:
            bounded.reason === "payload_too_large" ? "response_too_large" : "bff_stream_failed",
          title: "Bad Gateway",
          detail:
            bounded.reason === "payload_too_large"
              ? `Paymos BFF response exceeded maximum allowed size (${maxResponseBytes} bytes).`
              : "Paymos BFF response stream terminated unexpectedly.",
        });
      }

      if (res.status < 200 || res.status > 299) {
        const retryAfterSeconds =
          res.status === 429 || res.status === 503
            ? parseRetryAfterSeconds(res.headers?.get("retry-after"))
            : undefined;
        throw PaymosHttpError.fromResponseBody(
          res.status,
          bounded.bytes,
          res.statusText,
          undefined,
          retryAfterSeconds,
        );
      }

      const parsed = parseStrictJsonObject(bounded.bytes, maxResponseBytes);
      if (!parsed.ok) {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "invalid_bff_json",
          title: "Bad Gateway",
          detail: "Paymos BFF returned invalid JSON.",
        });
      }

      return parsed.value;
    };

    const upsertInvoiceInStore = (
      sanitized: PaymosInvoiceState,
      makeActive: boolean,
      req: { token: symbol; epoch: number },
      staleGuard?: { readonly startEpochs: ReadonlyMap<string, number> },
    ): PaymosInvoiceState => {
      if (!endRequestLoadingState(req.token, req.epoch)) {
        // Store was reset while this request was in flight; do not resurrect stale pre-reset state.
        return sanitized;
      }

      const key = formatInvoicePartitionKey(sanitized.is_test, sanitized.invoice_id);
      const currentInvoices = get().invoices;
      const existing = Object.prototype.hasOwnProperty.call(currentInvoices, key)
        ? currentInvoices[key]
        : undefined;

      // [H-6] Guard against stale in-flight refreshInvoice responses when a newer mutation occurred during await.
      if (staleGuard !== undefined && existing !== undefined) {
        const startKeyEpoch = staleGuard.startEpochs.get(key) ?? 0;
        const currentKeyEpoch = keyEpochs.get(key) ?? 0;
        if (currentKeyEpoch !== startKeyEpoch) {
          const existingHighWater =
            existing.last_occurred_at !== undefined && existing.updated_at !== undefined
              ? Math.max(existing.last_occurred_at, existing.updated_at)
              : existing.last_occurred_at ?? existing.updated_at;
          const incomingStamp = sanitized.last_occurred_at ?? sanitized.updated_at;
          const isStrictlyNewer =
            incomingStamp !== undefined &&
            existingHighWater !== undefined &&
            incomingStamp > existingHighWater;
          if (!isStrictlyNewer) {
            set(
              {
                loading: activeOps.size > 0,
                pendingOperation: currentPendingOp(),
                error: null,
              } as Partial<TStore>,
            );
            return existing;
          }
        }
      }

      const reconciled = reconcilePaymosInvoiceState(existing, sanitized);
      if (reconciled.applied) {
        bumpKeyEpoch(key);
      }
      const syncedAt = nowSecondsFn();

      set(
        (state) => ({
          invoices: reconciled.applied
            ? Object.freeze({
                ...state.invoices,
                [key]: reconciled.invoice,
              })
            : state.invoices,
          activeInvoiceKey: makeActive ? key : state.activeInvoiceKey,
          loading: activeOps.size > 0,
          pendingOperation: currentPendingOp(),
          error: null,
          lastSyncedAt: syncedAt,
        }) as Partial<TStore>,
      );

      return reconciled.invoice;
    };

    const recordFailure = (
      err: unknown,
      req?: { token: symbol; epoch: number },
    ): never => {
      if (req !== undefined && !endRequestLoadingState(req.token, req.epoch)) {
        throw err;
      }
      const storeErr = toPaymosStoreError(err);
      set(
        {
          loading: activeOps.size > 0,
          pendingOperation: currentPendingOp(),
          error: storeErr,
        } as Partial<TStore>,
      );
      throw err;
    };

    return {
      ...buildInitialSliceState(),

      async createInvoice(input: CreatePaymosInvoiceInput): Promise<PaymosInvoiceState> {
        let payload: Readonly<Record<string, unknown>>;
        try {
          payload = validateCreateInvoiceInput(input, defaultProjectId);
        } catch (err) {
          return recordFailure(err);
        }

        const req = beginRequest("create");

        try {
          const raw = await executeBffJson("POST", createPath, payload);
          const sanitized = sanitizePaymosInvoiceState(raw);
          return upsertInvoiceInStore(sanitized, true, req);
        } catch (err) {
          return recordFailure(err, req);
        }
      },

      async refreshInvoice(invoiceId: string): Promise<PaymosInvoiceState> {
        let validId: string;
        try {
          validId = assertValidInvoiceId(invoiceId);
        } catch (err) {
          return recordFailure(err);
        }

        const liveKey = formatInvoicePartitionKey(false, validId);
        const testKey = formatInvoicePartitionKey(true, validId);
        const startEpochs = new Map<string, number>([
          [liveKey, keyEpochs.get(liveKey) ?? 0],
          [testKey, keyEpochs.get(testKey) ?? 0],
        ]);

        const req = beginRequest("refresh");

        try {
          const raw = await executeBffJson("GET", getPathFn(validId));
          const sanitized = sanitizePaymosInvoiceState(raw);
          if (sanitized.invoice_id !== validId) {
            throw PaymosHttpError.fromProblemInput({
              status: 502,
              code: "invoice_id_mismatch",
              title: "Bad Gateway",
              detail: "Paymos BFF returned an invoice_id that did not match the requested invoice.",
            });
          }
          return upsertInvoiceInStore(sanitized, false, req, { startEpochs });
        } catch (err) {
          return recordFailure(err, req);
        }
      },

      async cancelInvoice(invoiceId: string, reason: string): Promise<PaymosInvoiceState> {
        let validId: string;
        let validReason: string;
        try {
          validId = assertValidInvoiceId(invoiceId);
          validReason = assertValidCancelReason(reason);
        } catch (err) {
          return recordFailure(err);
        }

        const req = beginRequest("cancel");

        try {
          const raw = await executeBffJson("POST", cancelPathFn(validId), {
            reason: validReason,
          });
          const sanitized = sanitizePaymosInvoiceState(raw);
          if (sanitized.invoice_id !== validId) {
            throw PaymosHttpError.fromProblemInput({
              status: 502,
              code: "invoice_id_mismatch",
              title: "Bad Gateway",
              detail: "Paymos BFF returned an invoice_id that did not match the cancelled invoice.",
            });
          }
          return upsertInvoiceInStore(sanitized, false, req);
        } catch (err) {
          return recordFailure(err, req);
        }
      },

      applyWebhookSnapshot(
        event: PaymosReconcileWebhookEnvelope,
      ): PaymosReconcileInvoiceResult {
        const data = event && typeof event === "object" ? event.data : undefined;
        const rawInvoiceId = data && typeof data === "object" ? data.invoice_id : undefined;
        const rawIsTest = data && typeof data === "object" ? data.is_test : undefined;

        let existing: PaymosInvoiceState | undefined;
        if (typeof rawInvoiceId === "string" && typeof rawIsTest === "boolean") {
          const validId = assertValidInvoiceId(rawInvoiceId);
          const lookupKey = formatInvoicePartitionKey(rawIsTest, validId);
          const invMap = get().invoices;
          existing = Object.prototype.hasOwnProperty.call(invMap, lookupKey)
            ? invMap[lookupKey]
            : undefined;
        }

        const result = reconcilePaymosInvoiceWebhook(existing, event);
        if (result.applied) {
          bumpKeyEpoch(result.key);
          const syncedAt = nowSecondsFn();
          set(
            (state) => ({
              invoices: Object.freeze({
                ...state.invoices,
                [result.key]: result.invoice,
              }),
              lastSyncedAt: syncedAt,
            }) as Partial<TStore>,
          );
        }
        return result;
      },

      selectInvoice(invoiceKeyOrId: string | null, isTest?: boolean): void {
        if (invoiceKeyOrId === null) {
          set({ activeInvoiceKey: null } as Partial<TStore>);
          return;
        }
        let key: string;
        if (isTest !== undefined) {
          key = formatInvoicePartitionKey(isTest, invoiceKeyOrId);
        } else {
          const parsed = parseInvoicePartitionKey(invoiceKeyOrId);
          if (parsed === null) {
            throw new RangeError(
              'selectInvoice expects a partition key "<live|test>:<invoice_id>" or (invoiceId, isTest).',
            );
          }
          key = `${parsed.environment}:${parsed.invoiceId}`;
        }
        const invMap = get().invoices;
        if (!Object.prototype.hasOwnProperty.call(invMap, key)) {
          throw new RangeError(`Invoice "${key}" is not present in store state.`);
        }
        set({ activeInvoiceKey: key } as Partial<TStore>);
      },

      clearError(): void {
        set({ error: null } as Partial<TStore>);
      },

      reset(): void {
        resetEpoch += 1;
        keyEpochs.clear();
        activeOps.clear();
        set(buildInitialSliceState() as Partial<TStore>);
      },
    };
  };
}

/** Pure selector returning the currently selected Paymos checkout invoice (or `null`). */
export function selectActiveInvoice(state: PaymosInvoiceSliceState): PaymosInvoiceState | null {
  if (state.activeInvoiceKey === null) return null;
  return Object.prototype.hasOwnProperty.call(state.invoices, state.activeInvoiceKey)
    ? (state.invoices[state.activeInvoiceKey] ?? null)
    : null;
}

/** Pure selector factory returning a single invoice from its strict `<live|test>:<invoice_id>` partition. */
export function selectInvoiceById(
  invoiceId: string,
  isTest: boolean,
): (state: PaymosInvoiceSliceState) => PaymosInvoiceState | undefined {
  const key = formatInvoicePartitionKey(isTest, invoiceId);
  return (state) =>
    Object.prototype.hasOwnProperty.call(state.invoices, key) ? state.invoices[key] : undefined;
}

/** Pure selector factory returning all invoices belonging to either Sandbox (`true`) or Production (`false`). */
export function selectInvoicesByEnvironment(
  isTest: boolean,
): (state: PaymosInvoiceSliceState) => readonly PaymosInvoiceState[] {
  const prefix = isTest ? "test:" : "live:";
  return (state) => {
    const out: PaymosInvoiceState[] = [];
    for (const key of Object.keys(state.invoices)) {
      if (key.startsWith(prefix)) {
        const inv = state.invoices[key];
        if (inv !== undefined && inv.is_test === isTest) {
          out.push(inv);
        }
      }
    }
    return Object.freeze(out);
  };
}

/** Pure selector returning the validated Hosted Checkout URL of the active invoice (or `null`). */
export function selectPaymosCheckoutUrl(state: PaymosInvoiceSliceState): string | null {
  if (state.activeInvoiceKey === null) return null;
  const parsedKey = parseInvoicePartitionKey(state.activeInvoiceKey);
  if (parsedKey === null) return null;
  const active = selectActiveInvoice(state);
  if (!active) return null;
  if (
    active.invoice_id !== parsedKey.invoiceId ||
    active.is_test !== (parsedKey.environment === "test")
  ) {
    return null;
  }
  const candidate = active.hosted_checkout_url ?? active.payment_url;
  if (typeof candidate !== "string") return null;
  const checked = validateCheckoutUrl(candidate, active.invoice_id);
  return checked.valid ? checked.url : null;
}
