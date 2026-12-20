/**
 * Strict bounded RFC 8259 JSON parser, RFC 9457 `ProblemDetails`
 * parser/formatter, serializable `PaymosStoreError`, and typed Paymos error
 * hierarchy for `zustand-paymos`.
 *
 * 100% browser-safe and Node.js-safe (zero Node built-ins, zero Buffer/process).
 */

import {
  getPaymosHttpErrorCategory,
  MAX_PAYLOAD_BYTES,
  PAYMOS_PROBLEM_TYPE_BASE,
  type PaymosHttpErrorCategory,
} from "./catalog.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  isWellFormedUtf8String,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  toAsciiLowerCase,
} from "./redactor.js";

export const MAX_JSON_DEPTH = 32;
export const MAX_JSON_NUMBER_LENGTH = 64;
export const MAX_PROBLEM_STRING_LENGTH = 512;
export const MAX_PROBLEM_ERRORS = 50;
export const MAX_RETRY_AFTER_SECONDS = 86_400;

/** Canonical RFC 9457 ProblemDetails HTTP response headers. */
export const PROBLEM_JSON_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Type": "application/problem+json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
});

/** Canonical hardened JSON HTTP response headers for non-error JSON responses. */
export const HARDENED_JSON_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
});

const PROTECTED_SECURITY_HEADER_NAMES: ReadonlySet<string> = new Set([
  "content-type",
  "x-content-type-options",
  "cache-control",
]);

const RFC9110_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;

export interface ProblemErrorItem {
  readonly code: string;
  readonly field?: string | null | undefined;
  readonly message: string;
}

export interface ProblemDetailsData {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code?: string | undefined;
  readonly instance?: string | undefined;
  readonly field?: string | null | undefined;
  readonly errors?: readonly ProblemErrorItem[] | undefined;
  readonly trace_id?: string | undefined;
  readonly category?: PaymosHttpErrorCategory | undefined;
}

/**
 * Clean, serializable, secret-scrubbed error representation stored inside
 * Zustand invoice slice state (safe for DevTools and `persist` storage).
 */
export interface PaymosStoreError {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly category?: PaymosHttpErrorCategory | undefined;
  readonly field?: string | null | undefined;
  readonly fieldErrors?: Readonly<Record<string, string>> | undefined;
  readonly retryAfterSeconds?: number | undefined;
}

export interface CreateProblemDetailsInput {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly type?: string | undefined;
  readonly field?: string | null | undefined;
  readonly errors?: readonly ProblemErrorItem[] | undefined;
  readonly instance?: string | undefined;
  readonly traceId?: string | undefined;
  readonly secrets?: readonly (string | null | undefined)[] | undefined;
  readonly extraHeaders?: Readonly<Record<string, string>> | undefined;
  readonly retryAfterSeconds?: number | undefined;
}

export interface ProblemDetailsHttpResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly problem: ProblemDetailsData;
  readonly body: string;
}

export type StrictJsonErrorCode =
  | "invalid_utf8"
  | "payload_too_large"
  | "root_not_object"
  | "max_depth_exceeded"
  | "unsafe_json_payload"
  | "duplicate_json_key"
  | "invalid_json";

export type StrictJsonParseResult =
  | { readonly ok: true; readonly value: Record<string, unknown>; readonly jsonText: string }
  | { readonly ok: false; readonly reason: StrictJsonErrorCode; readonly message: string };

export type StrictJsonValueParseResult =
  | { readonly ok: true; readonly value: unknown; readonly jsonText: string }
  | { readonly ok: false; readonly reason: StrictJsonErrorCode; readonly message: string };

const SAFE_PROBLEM_CODE_RE = /^[a-z0-9_.-]{1,64}$/;
const PRINTABLE_ASCII_URI_RE = /^[\x21-\x7e]{1,512}$/;
const FORBIDDEN_PROBLEM_URI_CHARS_RE = /[@\\"<>`{}^|']/;
const PERCENT_ENCODED_CTRL_RE = /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i;
const STRICT_PORT_RE = /^[1-9]\d{0,4}$/;
const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const utf8Encoder = new TextEncoder();

export function getUtf8ByteLengthBounded(
  input: string | Uint8Array,
  maxBytes: number,
): number {
  if (input instanceof Uint8Array) {
    return input.byteLength;
  }
  if (input.length > maxBytes) {
    return maxBytes + 1;
  }
  return utf8Encoder.encode(input).byteLength;
}

function isSafeResponseHeaderValue(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 1_024) return false;
  if (!isWellFormedUtf8String(value)) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code >= 0x7f) return false;
  }
  return true;
}

export function mergeProtectedHttpHeaders(
  baseHeaders: Readonly<Record<string, string>>,
  extraHeaders?: Readonly<Record<string, string>> | null,
): Readonly<Record<string, string>> {
  if (!extraHeaders || typeof extraHeaders !== "object" || Array.isArray(extraHeaders)) {
    return baseHeaders;
  }
  const merged: Record<string, string> = {};
  const seenLower = new Set<string>();
  for (const key of Object.keys(baseHeaders)) {
    const val = baseHeaders[key];
    if (typeof val === "string") {
      merged[key] = val;
      seenLower.add(toAsciiLowerCase(key));
    }
  }
  for (const key of Object.keys(extraHeaders)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key) || !RFC9110_HEADER_NAME_RE.test(key)) continue;
    const lower = toAsciiLowerCase(key);
    if (PROTECTED_SECURITY_HEADER_NAMES.has(lower) || seenLower.has(lower)) {
      continue;
    }
    const val = extraHeaders[key];
    if (!isSafeResponseHeaderValue(val)) continue;
    merged[key] = val;
    seenLower.add(lower);
  }
  return Object.freeze(merged);
}

export function containsRawLoneJsonSurrogate(raw: string): boolean {
  const len = raw.length;
  for (let i = 0; i < len; i += 1) {
    if (raw.charCodeAt(i) !== 0x5c) continue;
    let bsEnd = i + 1;
    while (bsEnd < len && raw.charCodeAt(bsEnd) === 0x5c) bsEnd += 1;
    if ((bsEnd - i) % 2 === 0 || bsEnd >= len) {
      i = bsEnd - 1;
      continue;
    }
    if (
      raw[bsEnd] === "u" &&
      bsEnd + 4 < len &&
      /^[0-9a-fA-F]{4}$/.test(raw.slice(bsEnd + 1, bsEnd + 5))
    ) {
      const cu = Number.parseInt(raw.slice(bsEnd + 1, bsEnd + 5), 16);
      if (cu >= 0xd800 && cu <= 0xdbff) {
        if (
          bsEnd + 10 < len &&
          raw[bsEnd + 5] === "\\" &&
          raw[bsEnd + 6] === "u" &&
          /^[0-9a-fA-F]{4}$/.test(raw.slice(bsEnd + 7, bsEnd + 11))
        ) {
          const lo = Number.parseInt(raw.slice(bsEnd + 7, bsEnd + 11), 16);
          if (lo >= 0xdc00 && lo <= 0xdfff) {
            i = bsEnd + 10;
            continue;
          }
        }
        return true;
      }
      if (cu >= 0xdc00 && cu <= 0xdfff) return true;
    }
    i = bsEnd;
  }
  return false;
}

class StrictJsonFailure extends Error {
  readonly reason: StrictJsonErrorCode;
  constructor(reason: StrictJsonErrorCode) {
    super(reason);
    this.reason = reason;
  }
}

class StrictJsonParser {
  private readonly text: string;
  private readonly len: number;
  private pos = 0;

  constructor(text: string) {
    this.text = text;
    this.len = text.length;
  }

  parseRootObject(): Record<string, unknown> {
    this.skipWs();
    if (this.pos >= this.len || this.text[this.pos] !== "{") {
      throw new StrictJsonFailure("root_not_object");
    }
    const obj = this.parseObject(1);
    this.skipWs();
    if (this.pos !== this.len) {
      throw new StrictJsonFailure("invalid_json");
    }
    return obj;
  }

  parseRootValue(): unknown {
    this.skipWs();
    if (this.pos >= this.len) throw new StrictJsonFailure("invalid_json");
    const val = this.parseValue(0);
    this.skipWs();
    if (this.pos !== this.len) {
      throw new StrictJsonFailure("invalid_json");
    }
    return val;
  }

  private skipWs(): void {
    while (this.pos < this.len) {
      const c = this.text.charCodeAt(this.pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) this.pos += 1;
      else break;
    }
  }

  private parseValue(depth: number): unknown {
    this.skipWs();
    if (this.pos >= this.len) throw new StrictJsonFailure("invalid_json");
    const ch = this.text[this.pos]!;
    if (ch === "{") return this.parseObject(depth + 1);
    if (ch === "[") return this.parseArray(depth + 1);
    if (ch === '"') return this.parseString();
    if (ch === "t") return this.parseLiteral("true", true);
    if (ch === "f") return this.parseLiteral("false", false);
    if (ch === "n") return this.parseLiteral("null", null);
    if (ch === "-" || (ch >= "0" && ch <= "9")) return this.parseNumber();
    throw new StrictJsonFailure("invalid_json");
  }

  private parseObject(depth: number): Record<string, unknown> {
    if (depth > MAX_JSON_DEPTH) throw new StrictJsonFailure("max_depth_exceeded");
    this.pos += 1;
    this.skipWs();
    const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const seen = new Set<string>();
    if (this.pos < this.len && this.text[this.pos] === "}") {
      this.pos += 1;
      return out;
    }
    while (true) {
      this.skipWs();
      if (this.pos >= this.len || this.text[this.pos] !== '"') {
        throw new StrictJsonFailure("invalid_json");
      }
      const key = this.parseString();
      if (FORBIDDEN_OBJECT_KEYS.has(key)) {
        throw new StrictJsonFailure("unsafe_json_payload");
      }
      if (seen.has(key)) {
        throw new StrictJsonFailure("duplicate_json_key");
      }
      seen.add(key);
      this.skipWs();
      if (this.pos >= this.len || this.text[this.pos] !== ":") {
        throw new StrictJsonFailure("invalid_json");
      }
      this.pos += 1;
      const val = this.parseValue(depth);
      Object.defineProperty(out, key, {
        value: val,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      this.skipWs();
      if (this.pos >= this.len) throw new StrictJsonFailure("invalid_json");
      const sep = this.text[this.pos]!;
      if (sep === "}") {
        this.pos += 1;
        return out;
      }
      if (sep !== ",") throw new StrictJsonFailure("invalid_json");
      this.pos += 1;
    }
  }

  private parseArray(depth: number): unknown[] {
    if (depth > MAX_JSON_DEPTH) throw new StrictJsonFailure("max_depth_exceeded");
    this.pos += 1;
    this.skipWs();
    const arr: unknown[] = [];
    if (this.pos < this.len && this.text[this.pos] === "]") {
      this.pos += 1;
      return arr;
    }
    while (true) {
      arr.push(this.parseValue(depth));
      this.skipWs();
      if (this.pos >= this.len) throw new StrictJsonFailure("invalid_json");
      const sep = this.text[this.pos]!;
      if (sep === "]") {
        this.pos += 1;
        return arr;
      }
      if (sep !== ",") throw new StrictJsonFailure("invalid_json");
      this.pos += 1;
    }
  }

  private parseString(): string {
    const start = this.pos;
    this.pos += 1;
    while (this.pos < this.len) {
      const code = this.text.charCodeAt(this.pos);
      if (code === 0x22) {
        const slice = this.text.slice(start, this.pos + 1);
        this.pos += 1;
        return JSON.parse(slice) as string;
      }
      if (code === 0x5c) {
        this.pos += 2;
        if (this.pos > this.len) throw new Error("invalid_json");
        continue;
      }
      if (code <= 0x1f) throw new Error("invalid_json");
      this.pos += 1;
    }
    throw new Error("invalid_json");
  }

  private parseLiteral<T>(expected: string, value: T): T {
    if (!this.text.startsWith(expected, this.pos)) throw new Error("invalid_json");
    this.pos += expected.length;
    return value;
  }

  private parseNumber(): number {
    const start = this.pos;
    if (this.text[this.pos] === "-") this.pos += 1;
    if (this.pos >= this.len) throw new Error("invalid_json");
    if (this.text[this.pos] === "0") {
      this.pos += 1;
    } else if (this.text[this.pos]! >= "1" && this.text[this.pos]! <= "9") {
      while (this.pos < this.len && this.text[this.pos]! >= "0" && this.text[this.pos]! <= "9") {
        this.pos += 1;
        if (this.pos - start > MAX_JSON_NUMBER_LENGTH) throw new Error("invalid_json");
      }
    } else {
      throw new Error("invalid_json");
    }
    let hasDotOrExp = false;
    if (this.pos < this.len && this.text[this.pos] === ".") {
      hasDotOrExp = true;
      this.pos += 1;
      const fracStart = this.pos;
      while (this.pos < this.len && this.text[this.pos]! >= "0" && this.text[this.pos]! <= "9") {
        this.pos += 1;
        if (this.pos - start > MAX_JSON_NUMBER_LENGTH) throw new Error("invalid_json");
      }
      if (this.pos === fracStart) throw new Error("invalid_json");
    }
    const mantissaEnd = this.pos;
    if (this.pos < this.len && (this.text[this.pos] === "e" || this.text[this.pos] === "E")) {
      hasDotOrExp = true;
      this.pos += 1;
      if (this.pos < this.len && (this.text[this.pos] === "+" || this.text[this.pos] === "-")) {
        this.pos += 1;
      }
      const expStart = this.pos;
      while (this.pos < this.len && this.text[this.pos]! >= "0" && this.text[this.pos]! <= "9") {
        this.pos += 1;
        if (this.pos - start > MAX_JSON_NUMBER_LENGTH) throw new Error("invalid_json");
      }
      if (this.pos === expStart) throw new Error("invalid_json");
      const expToken = this.text.slice(expStart, this.pos);
      if (expToken.length > 4 || Number(expToken) > 308) {
        throw new Error("invalid_json");
      }
    }
    const token = this.text.slice(start, this.pos);
    if (token.length > MAX_JSON_NUMBER_LENGTH) throw new Error("invalid_json");
    const num = Number(token);
    if (!Number.isFinite(num)) throw new Error("invalid_json");
    if (!hasDotOrExp && !Number.isSafeInteger(num)) {
      throw new Error("invalid_json");
    }
    if (num === 0) {
      const mantissa = this.text.slice(start, mantissaEnd);
      if (/[1-9]/.test(mantissa)) {
        throw new Error("invalid_json");
      }
    }
    return num;
  }
}

function decodeStrictJsonInput(
  rawBody: string | Uint8Array,
  maxBytes: number,
):
  | { readonly ok: true; readonly jsonText: string }
  | { readonly ok: false; readonly reason: StrictJsonErrorCode; readonly message: string } {
  if (typeof rawBody !== "string" && !(rawBody instanceof Uint8Array)) {
    return Object.freeze({
      ok: false,
      reason: "invalid_json",
      message: "JSON payload must be a string or Uint8Array.",
    });
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_PAYLOAD_BYTES) {
    return Object.freeze({
      ok: false,
      reason: "payload_too_large",
      message: `maxBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`,
    });
  }
  if (getUtf8ByteLengthBounded(rawBody, maxBytes) > maxBytes) {
    return Object.freeze({
      ok: false,
      reason: "payload_too_large",
      message: `JSON payload exceeds maximum allowed size (${maxBytes} bytes).`,
    });
  }

  let jsonText: string;
  if (typeof rawBody === "string") {
    if (!isWellFormedUtf8String(rawBody)) {
      return Object.freeze({
        ok: false,
        reason: "invalid_utf8",
        message: "JSON payload contains invalid UTF-8 surrogate code units.",
      });
    }
    jsonText = rawBody;
  } else {
    try {
      jsonText = fatalUtf8Decoder.decode(rawBody);
    } catch {
      return Object.freeze({
        ok: false,
        reason: "invalid_utf8",
        message: "JSON payload is not valid UTF-8.",
      });
    }
  }

  if (jsonText.charCodeAt(0) === 0xfeff) {
    return Object.freeze({
      ok: false,
      reason: "invalid_utf8",
      message: "JSON payload must not begin with a UTF-8 BOM.",
    });
  }

  if (containsRawLoneJsonSurrogate(jsonText)) {
    return Object.freeze({
      ok: false,
      reason: "invalid_utf8",
      message: "JSON payload contains unpaired JSON UTF-16 surrogates.",
    });
  }

  return { ok: true, jsonText };
}

function toStrictJsonFailure(err: unknown): {
  readonly ok: false;
  readonly reason: StrictJsonErrorCode;
  readonly message: string;
} {
  const tag: StrictJsonErrorCode =
    err instanceof StrictJsonFailure ? err.reason : "invalid_json";
  if (tag === "unsafe_json_payload") {
    return Object.freeze({
      ok: false,
      reason: "unsafe_json_payload",
      message: "JSON payload contains forbidden prototype-polluting keys.",
    });
  }
  if (tag === "duplicate_json_key") {
    return Object.freeze({
      ok: false,
      reason: "duplicate_json_key",
      message: "JSON payload contains duplicate object keys.",
    });
  }
  if (tag === "max_depth_exceeded") {
    return Object.freeze({
      ok: false,
      reason: "max_depth_exceeded",
      message: `JSON payload exceeds maximum allowed nesting depth (${MAX_JSON_DEPTH}).`,
    });
  }
  if (tag === "root_not_object") {
    return Object.freeze({
      ok: false,
      reason: "root_not_object",
      message: "JSON payload root must be an object.",
    });
  }
  return Object.freeze({
    ok: false,
    reason: "invalid_json",
    message: "Payload is not valid RFC 8259 JSON.",
  });
}

export function parseStrictJsonObject(
  rawBody: string | Uint8Array,
  maxBytes: number = MAX_PAYLOAD_BYTES,
): StrictJsonParseResult {
  const decoded = decodeStrictJsonInput(rawBody, maxBytes);
  if (!decoded.ok) return decoded;
  try {
    const value = new StrictJsonParser(decoded.jsonText).parseRootObject();
    return Object.freeze({ ok: true, value, jsonText: decoded.jsonText });
  } catch (err) {
    return toStrictJsonFailure(err);
  }
}

export function parseStrictJsonValue(
  rawBody: string | Uint8Array,
  maxBytes: number = MAX_PAYLOAD_BYTES,
): StrictJsonValueParseResult {
  const decoded = decodeStrictJsonInput(rawBody, maxBytes);
  if (!decoded.ok) return decoded;
  try {
    const value = new StrictJsonParser(decoded.jsonText).parseRootValue();
    return Object.freeze({ ok: true, value, jsonText: decoded.jsonText });
  } catch (err) {
    return toStrictJsonFailure(err);
  }
}

export const strictJsonParse = parseStrictJsonValue;

export function isSafeProblemCode(
  code: unknown,
  secrets?: readonly (string | null | undefined)[],
): code is string {
  if (typeof code !== "string" || !SAFE_PROBLEM_CODE_RE.test(code)) return false;
  if (containsAnchoredSecretPrefix(code)) return false;
  if (redactSecrets(code, secrets) !== code) return false;
  return true;
}

export function validateProblemTypeUri(
  rawType: unknown,
  secrets?: readonly (string | null | undefined)[],
): string | null {
  if (typeof rawType !== "string" || rawType.length === 0) return null;
  if (containsControlChar(rawType) || !isWellFormedUtf8String(rawType)) return null;
  if (rawType === "about:blank") return "about:blank";
  if (
    !PRINTABLE_ASCII_URI_RE.test(rawType) ||
    !rawType.startsWith("https://") ||
    FORBIDDEN_PROBLEM_URI_CHARS_RE.test(rawType) ||
    PERCENT_ENCODED_CTRL_RE.test(rawType) ||
    containsAnchoredSecretPrefix(rawType)
  ) {
    return null;
  }

  const firstHash = rawType.indexOf("#");
  if (firstHash !== -1 && rawType.indexOf("#", firstHash + 1) !== -1) {
    return null;
  }

  const tail = rawType.slice("https://".length);
  const authEndIdx = tail.search(/[/?#]/);
  const authority = authEndIdx === -1 ? tail : tail.slice(0, authEndIdx);
  const rest = authEndIdx === -1 ? "" : tail.slice(authEndIdx);
  if (authority.length === 0 || rest.includes("[") || rest.includes("]")) {
    return null;
  }
  let rawPort: string | null = null;
  if (authority.startsWith("[")) {
    const closeBracket = authority.indexOf("]");
    if (closeBracket <= 1) return null;
    const inside = authority.slice(1, closeBracket);
    if (inside.includes("[") || inside.includes("]")) return null;
    const after = authority.slice(closeBracket + 1);
    if (after.includes("[") || after.includes("]")) return null;
    if (after.length > 0) {
      if (!after.startsWith(":")) return null;
      rawPort = after.slice(1);
    }
  } else {
    if (authority.includes("[") || authority.includes("]")) return null;
    const colonIdx = authority.indexOf(":");
    if (colonIdx !== -1) {
      if (colonIdx === 0 || authority.indexOf(":", colonIdx + 1) !== -1) return null;
      rawPort = authority.slice(colonIdx + 1);
    }
  }
  if (rawPort !== null) {
    if (!STRICT_PORT_RE.test(rawPort)) return null;
    const portNum = Number(rawPort);
    if (portNum < 1 || portNum > 65_535) return null;
  }

  const sanitized = sanitizeForDisplay(rawType, secrets);
  if (sanitized !== rawType) return null;
  let parsed: URL;
  try {
    parsed = new URL(rawType);
  } catch {
    return null;
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.hostname === "" ||
    parsed.username !== "" ||
    parsed.password !== ""
  ) {
    return null;
  }
  return rawType;
}

export function createProblemDetails(input: CreateProblemDetailsInput): ProblemDetailsData {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    const defaultCategory = getPaymosHttpErrorCategory(500);
    return Object.freeze({
      type: `${PAYMOS_PROBLEM_TYPE_BASE}internal_error`,
      title: "Error",
      status: 500,
      detail: "Request failed.",
      code: "internal_error",
      ...(defaultCategory !== undefined ? { category: defaultCategory } : {}),
    });
  }
  const status =
    Number.isInteger(input.status) && input.status >= 400 && input.status <= 599
      ? input.status
      : 500;
  const secrets = input.secrets;
  const normalizedCode = isSafeProblemCode(input.code, secrets) ? input.code : "internal_error";
  const resolvedType =
    input.type !== undefined
      ? validateProblemTypeUri(input.type, secrets) ?? `${PAYMOS_PROBLEM_TYPE_BASE}${normalizedCode}`
      : `${PAYMOS_PROBLEM_TYPE_BASE}${normalizedCode}`;
  const title = redactAndTruncate(input.title, 128, secrets) || "Error";
  const detail =
    redactAndTruncate(input.detail, MAX_PROBLEM_STRING_LENGTH, secrets) || "Request failed.";

  const problem: {
    type: string;
    title: string;
    status: number;
    detail: string;
    code: string;
    instance?: string;
    field?: string | null;
    errors?: readonly ProblemErrorItem[];
    trace_id?: string;
    category?: PaymosHttpErrorCategory;
  } = {
    type: resolvedType,
    title,
    status,
    detail,
    code: normalizedCode,
  };

  const category = getPaymosHttpErrorCategory(status);
  if (category !== undefined) {
    problem.category = category;
  }
  if (typeof input.instance === "string" && input.instance.trim() !== "") {
    const cleanInstance = sanitizeForDisplay(input.instance, secrets);
    if (cleanInstance !== "" && cleanInstance.length <= MAX_PROBLEM_STRING_LENGTH) {
      problem.instance = cleanInstance;
    }
  }
  if (input.field !== undefined) {
    problem.field = input.field === null ? null : redactAndTruncate(input.field, 128, secrets);
  }
  if (Array.isArray(input.errors) && input.errors.length > 0) {
    const cleanItems: ProblemErrorItem[] = [];
    for (const item of input.errors.slice(0, MAX_PROBLEM_ERRORS)) {
      if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
      const itemCode = isSafeProblemCode(item.code, secrets) ? item.code : "invalid";
      const cleanMsg = redactAndTruncate(item.message, 256, secrets) || "Validation error.";
      cleanItems.push(
        Object.freeze({
          code: itemCode,
          ...(item.field !== undefined
            ? {
                field: item.field === null ? null : redactAndTruncate(item.field, 128, secrets),
              }
            : {}),
          message: cleanMsg,
        }),
      );
    }
    if (cleanItems.length > 0) {
      problem.errors = Object.freeze(cleanItems);
    }
  }
  if (typeof input.traceId === "string" && input.traceId.trim() !== "") {
    problem.trace_id = redactAndTruncate(input.traceId, 128, secrets);
  }

  return Object.freeze(problem);
}

export function buildProblemDetailsHttpResponse(
  input: CreateProblemDetailsInput,
): ProblemDetailsHttpResponse {
  const problem = createProblemDetails(input);
  const extraHeaders =
    input && typeof input === "object" && !Array.isArray(input) ? input.extraHeaders : undefined;
  return Object.freeze({
    status: problem.status,
    headers: mergeProtectedHttpHeaders(PROBLEM_JSON_HEADERS, extraHeaders),
    problem,
    body: JSON.stringify(problem),
  });
}

export function parseProblemDetails(
  rawBody: string | Uint8Array,
  secrets?: readonly (string | null | undefined)[],
  options?: { readonly maxBytes?: number | undefined } | null,
): ProblemDetailsData | null {
  const opts = options && typeof options === "object" ? options : {};
  const maxBytes = opts.maxBytes ?? MAX_PAYLOAD_BYTES;
  const parsed = parseStrictJsonObject(rawBody, maxBytes);
  if (!parsed.ok) return null;

  const rec = parsed.value;
  if (
    typeof rec.status !== "number" ||
    !Number.isInteger(rec.status) ||
    rec.status < 400 ||
    rec.status > 599
  ) {
    return null;
  }
  if (typeof rec.title !== "string" || typeof rec.detail !== "string") {
    return null;
  }

  let validatedType = "about:blank";
  if (rec.type !== undefined) {
    const checked = validateProblemTypeUri(rec.type, secrets);
    if (checked === null) return null;
    validatedType = checked;
  }

  const rawCode = isSafeProblemCode(rec.code, secrets) ? rec.code : undefined;

  let parsedItems: readonly ProblemErrorItem[] | undefined;
  if (Array.isArray(rec.errors)) {
    const items: ProblemErrorItem[] = [];
    for (const rawItem of rec.errors.slice(0, MAX_PROBLEM_ERRORS)) {
      if (rawItem === null || typeof rawItem !== "object" || Array.isArray(rawItem)) continue;
      const entry = rawItem as Record<string, unknown>;
      if (typeof entry.code !== "string" || typeof entry.message !== "string") continue;
      items.push(
        Object.freeze({
          code: isSafeProblemCode(entry.code, secrets) ? entry.code : "invalid",
          ...(typeof entry.field === "string"
            ? { field: redactAndTruncate(entry.field, 128, secrets) }
            : entry.field === null
              ? { field: null }
              : {}),
          message: redactAndTruncate(entry.message, 256, secrets) || "Validation error.",
        }),
      );
    }
    if (items.length > 0) {
      parsedItems = Object.freeze(items);
    }
  }

  const category = getPaymosHttpErrorCategory(rec.status);
  const title = redactAndTruncate(rec.title, 128, secrets);
  const detail = redactAndTruncate(rec.detail, MAX_PROBLEM_STRING_LENGTH, secrets);
  if (title === "" || detail === "") return null;

  return Object.freeze({
    type: validatedType,
    title,
    status: rec.status,
    detail,
    ...(rawCode !== undefined ? { code: rawCode } : {}),
    ...(typeof rec.instance === "string"
      ? (() => {
          const cleanInstance = redactAndTruncate(rec.instance, MAX_PROBLEM_STRING_LENGTH, secrets);
          return cleanInstance !== "" ? { instance: cleanInstance } : {};
        })()
      : {}),
    ...(typeof rec.field === "string"
      ? { field: redactAndTruncate(rec.field, 128, secrets) }
      : rec.field === null
        ? { field: null }
        : {}),
    ...(parsedItems !== undefined ? { errors: parsedItems } : {}),
    ...(typeof rec.trace_id === "string"
      ? (() => {
          const cleanTrace = redactAndTruncate(rec.trace_id, 128, secrets);
          return cleanTrace !== "" ? { trace_id: cleanTrace } : {};
        })()
      : {}),
    ...(category !== undefined ? { category } : {}),
  });
}

function buildFieldErrorMap(
  problem: ProblemDetailsData,
): Readonly<Record<string, string>> | undefined {
  const map: Record<string, string> = {};
  let count = 0;
  if (problem.errors && problem.errors.length > 0) {
    for (const item of problem.errors) {
      if (
        typeof item.field === "string" &&
        item.field.length > 0 &&
        !FORBIDDEN_OBJECT_KEYS.has(item.field)
      ) {
        map[item.field] = item.message;
        count += 1;
      }
    }
  } else if (
    typeof problem.field === "string" &&
    problem.field.length > 0 &&
    !FORBIDDEN_OBJECT_KEYS.has(problem.field)
  ) {
    map[problem.field] = problem.detail;
    count += 1;
  }
  return count > 0 ? Object.freeze(map) : undefined;
}

const HTTP_DATE_SHAPE_RE =
  /^(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+GMT|(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday),\s+\d{2}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-\d{2}\s+\d{2}:\d{2}:\d{2}\s+GMT|(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?:\s\d|\d{2})\s+\d{2}:\d{2}:\d{2}\s+\d{4})$/;

export function parseRetryAfterSeconds(
  rawHeader: string | null | undefined,
  nowMs: number = Date.now(),
): number | undefined {
  if (
    typeof rawHeader !== "string" ||
    rawHeader.length === 0 ||
    rawHeader.length > 128 ||
    containsControlChar(rawHeader) ||
    !isWellFormedUtf8String(rawHeader)
  ) {
    return undefined;
  }
  const trimmed = rawHeader.replace(/^[\x20\x09]+|[\x20\x09]+$/g, "");
  if (trimmed.length === 0) return undefined;
  if (/^\d+$/.test(trimmed)) {
    if (trimmed.length > 10) return MAX_RETRY_AFTER_SECONDS;
    const parsed = Number(trimmed);
    if (!Number.isSafeInteger(parsed)) return MAX_RETRY_AFTER_SECONDS;
    return Math.min(MAX_RETRY_AFTER_SECONDS, Math.max(0, parsed));
  }
  if (!HTTP_DATE_SHAPE_RE.test(trimmed)) return undefined;
  const parsedDateMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedDateMs)) return undefined;
  const deltaSeconds = Math.ceil((parsedDateMs - nowMs) / 1_000);
  if (!Number.isFinite(deltaSeconds)) return undefined;
  return Math.min(MAX_RETRY_AFTER_SECONDS, Math.max(0, deltaSeconds));
}

function normalizeOptionalRetryAfterSeconds(value: number | undefined): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value)) return undefined;
  return Math.min(MAX_RETRY_AFTER_SECONDS, Math.max(0, Math.trunc(value)));
}

/**
 * Sanitized `PaymosHttpError` carrying RFC 9457 `ProblemDetails`.
 */
export class PaymosHttpError extends Error {
  readonly status: number;
  readonly body: ProblemDetailsData;
  readonly problemDetails: ProblemDetailsData;
  readonly code: string | undefined;
  readonly fieldErrors: Readonly<Record<string, string>> | undefined;
  readonly retryAfterSeconds: number | undefined;

  constructor(
    problem: ProblemDetailsData,
    secrets?: readonly (string | null | undefined)[],
    retryAfterSeconds?: number | undefined,
  ) {
    const safeMessage =
      redactAndTruncate(problem.detail || problem.title, MAX_PROBLEM_STRING_LENGTH, secrets) ||
      `HTTP ${problem.status}`;
    super(safeMessage);
    this.name = "PaymosHttpError";
    this.status = problem.status;
    this.problemDetails = problem;
    this.body = problem;
    this.code = problem.code;
    this.fieldErrors = buildFieldErrorMap(problem);
    this.retryAfterSeconds = normalizeOptionalRetryAfterSeconds(retryAfterSeconds);
    Object.setPrototypeOf(this, new.target.prototype);
  }

  static fromProblemInput(input: CreateProblemDetailsInput): PaymosHttpError {
    return new PaymosHttpError(createProblemDetails(input), input.secrets, input.retryAfterSeconds);
  }

  static fromResponseBody(
    status: number,
    rawBody: string | Uint8Array | null | undefined,
    fallbackTitle?: string,
    secrets?: readonly (string | null | undefined)[],
    retryAfterSeconds?: number | undefined,
  ): PaymosHttpError {
    const clampedStatus = Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
    if (
      rawBody !== undefined &&
      rawBody !== null &&
      (typeof rawBody === "string" ? rawBody.length > 0 : rawBody.byteLength > 0)
    ) {
      const parsed = parseProblemDetails(rawBody, secrets);
      if (parsed !== null) {
        return new PaymosHttpError(parsed, secrets, retryAfterSeconds);
      }
    }
    const category = getPaymosHttpErrorCategory(clampedStatus) ?? "http_error";
    const title =
      redactAndTruncate(fallbackTitle ?? `HTTP ${clampedStatus}`, 128, secrets) || "Error";
    const problem = createProblemDetails({
      status: clampedStatus,
      code: category,
      title,
      detail: `Paymos API request failed with HTTP ${clampedStatus}.`,
      secrets,
    });
    return new PaymosHttpError(problem, secrets, retryAfterSeconds);
  }

  toStoreError(): PaymosStoreError {
    return Object.freeze({
      status: this.status,
      code: this.code ?? getPaymosHttpErrorCategory(this.status) ?? "http_error",
      title: this.problemDetails.title,
      detail: this.problemDetails.detail,
      ...(this.problemDetails.category !== undefined
        ? { category: this.problemDetails.category }
        : {}),
      ...(this.problemDetails.field !== undefined ? { field: this.problemDetails.field } : {}),
      ...(this.fieldErrors !== undefined ? { fieldErrors: this.fieldErrors } : {}),
      ...(this.retryAfterSeconds !== undefined
        ? { retryAfterSeconds: this.retryAfterSeconds }
        : {}),
    });
  }
}

/**
 * Thrown when an incoming invoice, refund, or webhook update attempts to flip the
 * immutable `is_test` live/sandbox partition of an existing record.
 */
export class PaymosPartitionConflictError extends Error {
  readonly code = "is_test_partition_mismatch" as const;
  readonly recordId: string;
  readonly existingIsTest: boolean;
  readonly incomingIsTest: boolean;

  constructor(recordId: string, existingIsTest: boolean, incomingIsTest: boolean) {
    super(
      `Immutable is_test partition conflict for record "${recordId}": existing record is ${existingIsTest ? "sandbox (is_test=true)" : "live (is_test=false)"} but incoming update is ${incomingIsTest ? "sandbox (is_test=true)" : "live (is_test=false)"}.`,
    );
    this.name = "PaymosPartitionConflictError";
    this.recordId = recordId;
    this.existingIsTest = existingIsTest;
    this.incomingIsTest = incomingIsTest;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Thrown when Paymos invoice state, persisted storage snapshot, or request payload
 * fails strict validation (float financial fields, invalid `payment_url`, mismatched
 * checkout binding, invalid `paid_late_at`, prototype pollution, circular/oversized state,
 * or leaked credentials).
 */
export class PaymosStateError extends Error {
  readonly code = "invalid_paymos_state" as const;

  constructor(message: string) {
    super(message);
    this.name = "PaymosStateError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Thrown when a browser-side Zustand slice or middleware is misconfigured with
 * server-only Paymos credentials (`apiKey`, `apiSecret`, `webhookSecret`, or direct
 * Paymos API origins).
 */
export class PaymosBrowserCredentialError extends Error {
  readonly code = "browser_credential_forbidden" as const;

  constructor(
    message = "Paymos API keys, signing secrets, webhook secrets, and direct api.paymos.io calls are forbidden in browser Zustand stores; route requests through your server BFF using zustand-paymos/server.",
  ) {
    super(message);
    this.name = "PaymosBrowserCredentialError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Converts any thrown error (RFC 9457 `PaymosHttpError`, validation `RangeError`,
 * `PaymosStateError`, `PaymosPartitionConflictError`, or network failure) into a
 * clean, secret-scrubbed, JSON-serializable {@link PaymosStoreError}.
 */
export function toPaymosStoreError(
  err: unknown,
  _secrets?: readonly (string | null | undefined)[],
): PaymosStoreError {
  void _secrets;
  if (err instanceof PaymosHttpError) {
    return err.toStoreError();
  }
  if (err instanceof PaymosPartitionConflictError) {
    return Object.freeze({
      status: 409,
      code: err.code,
      title: "Conflict",
      detail: "Environment partition mismatch.",
      category: "conflict",
    });
  }
  if (err instanceof PaymosBrowserCredentialError) {
    return Object.freeze({
      status: 403,
      code: err.code,
      title: "Forbidden",
      detail: "Browser credential forbidden.",
      category: "permission",
    });
  }
  if (err instanceof PaymosStateError) {
    return Object.freeze({
      status: 400,
      code: err.code,
      title: "Invalid State",
      detail: "Invalid Paymos invoice state.",
      category: "validation",
    });
  }
  if (err instanceof RangeError || err instanceof TypeError) {
    return Object.freeze({
      status: 400,
      code: "validation_failed",
      title: "Validation Failed",
      detail: "Request validation failed.",
      category: "validation",
    });
  }
  return Object.freeze({
    status: 500,
    code: "store_operation_failed",
    title: "Request Failed",
    detail: "Paymos store operation failed.",
    category: "server",
  });
}
