/**
 * Zustand v4/v5 `paymosRedactingMiddleware` and `createPaymosSafeStorage` /
 * `createPaymosPersistStorage` for `zustand/middleware` `persist`.
 *
 * 100% browser-safe and Node.js-safe (zero `node:*`, `Buffer`, or `process` imports;
 * zero runtime dependencies).
 *
 * Security invariants:
 * - Intercepts `set`, `setState`, `getState`, and `subscribe` payloads to scrub
 *   accidentally injected Paymos credentials (`pk_*`, `rk_*`, `sk_*`, `rs_*`, `whsec_*`),
 *   `Authorization` / `HMAC-SHA256` tokens, `X-Webhook-Signature` values, URL userinfo,
 *   and ANSI/VT500 bypass sequences in guaranteed linear `O(N)` time.
 * - Preserves Zustand store action functions intact while stripping/rejecting
 *   prototype-polluting keys (`__proto__`, `constructor`, `prototype`).
 * - `createPaymosSafeStorage` refuses to persist raw secrets, scrubs strings on both
 *   `setItem` and `getItem`, guards against prototype pollution, and cleanly rejects
 *   circular or oversized (`> 1 MiB`) state snapshots.
 */

import { MAX_PAYLOAD_BYTES } from "./catalog.js";
import {
  getUtf8ByteLengthBounded,
  MAX_JSON_DEPTH,
  parseStrictJsonValue,
  PaymosStateError,
} from "./problemDetails.js";
import {
  containsControlChar,
  containsLoneSurrogate,
  containsNonWidgetSecretPrefix,
  isCleanAllowingWidgetToken,
  isWellFormedUtf8String,
  REDACTED,
  redactSecrets,
  sanitizeForDisplay,
  toAsciiLowerCase,
} from "./redactor.js";
import type {
  ZustandPersistStorage,
  ZustandSetState,
  ZustandStateCreator,
  ZustandStateStorage,
  ZustandStorageValue,
  ZustandSubscribeListener,
} from "./zustandTypes.js";

const FORBIDDEN_PROTO_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const SENSITIVE_FIELD_KEYS: ReadonlySet<string> = new Set([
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
  "secondarywebhooksecret",
  "secondary_webhook_secret",
  "previoussecret",
  "previous_secret",
  "authorization",
  "proxy-authorization",
  "proxy_authorization",
  "x-webhook-signature",
  "x_webhook_signature",
  "privatekey",
  "private_key",
]);

const MAX_SCRUB_DEPTH = MAX_JSON_DEPTH;
const MAX_SCRUB_NODES = 16_384;

export interface PaymosRedactingMiddlewareOptions {
  /** Optional explicit secret strings to redact in addition to built-in Paymos patterns. */
  readonly explicitSecrets?: readonly (string | null | undefined)[] | undefined;
  /**
   * When `true` (default), strips ECMA-48 ANSI/C1/control sequences after redacting secrets.
   */
  readonly scrubControls?: boolean | undefined;
  /**
   * Controls behavior when prototype-polluting keys (`__proto__`, `constructor`, `prototype`)
   * are encountered in state updates: `"strip"` (default in middleware) or `"throw"`.
   */
  readonly onPrototypeKey?: "strip" | "throw" | undefined;
  /**
   * Controls behavior when circular object references are encountered in state updates:
   * `"throw"` (default) rejects circular state snapshots cleanly; `"preserve"` skips cycles.
   */
  readonly onCircular?: "throw" | "preserve" | undefined;
}

export interface PaymosSafeStorageOptions {
  /** Maximum UTF-8 byte length permitted per persisted snapshot (default & cap: `1 MiB`). */
  readonly maxBytes?: number | undefined;
  /** Optional explicit secret strings to detect/scrub. */
  readonly explicitSecrets?: readonly (string | null | undefined)[] | undefined;
  /**
   * Behavior when raw secrets are encountered on `setItem`:
   * - `"scrub"` (default): scrubs secrets to `"[REDACTED]"` before writing to `baseStorage`
   *   so raw secrets are NEVER persisted.
   * - `"reject"`: refuses the write entirely and throws {@link PaymosStateError} without
   *   calling `baseStorage.setItem`.
   */
  readonly onSecret?: "scrub" | "reject" | undefined;
}

interface ScrubResult<T> {
  readonly value: T;
  readonly redacted: boolean;
  readonly changed: boolean;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isWidgetExternalIdKey(prop: string, parentKey: string): boolean {
  return prop === "external_order_id" || (parentKey === "order" && prop === "external_id");
}

function scrubStringLeaf(
  raw: string,
  allowWidgetToken: boolean,
  scrubControls: boolean,
  explicitSecrets?: readonly (string | null | undefined)[],
): { readonly value: string; readonly redacted: boolean } {
  if (raw.length === 0) return { value: raw, redacted: false };

  if (
    allowWidgetToken &&
    !containsNonWidgetSecretPrefix(raw) &&
    isCleanAllowingWidgetToken(raw, explicitSecrets)
  ) {
    if (scrubControls && (containsControlChar(raw) || containsLoneSurrogate(raw))) {
      return { value: sanitizeForDisplay(raw, explicitSecrets), redacted: false };
    }
    return { value: raw, redacted: false };
  }

  const afterRedact = redactSecrets(raw, explicitSecrets);
  const hadSecret = afterRedact !== raw;
  if (!scrubControls) {
    return { value: afterRedact, redacted: hadSecret };
  }

  if (hadSecret || containsControlChar(raw) || containsLoneSurrogate(raw)) {
    const cleaned = sanitizeForDisplay(raw, explicitSecrets);
    return {
      value: cleaned,
      redacted: hadSecret || cleaned.includes(REDACTED),
    };
  }
  return { value: raw, redacted: false };
}

/**
 * Recursively scrubs strings, sensitive keys, ANSI/VT500 bypasses, URL userinfo,
 * and prototype-polluting keys from a Zustand state slice or storage value while
 * preserving store action functions intact.
 */
export function scrubPaymosStateValue<T>(
  input: T,
  options?: {
    readonly explicitSecrets?: readonly (string | null | undefined)[] | undefined;
    readonly scrubControls?: boolean | undefined;
    readonly onPrototypeKey?: "strip" | "throw" | undefined;
    readonly onCircular?: "throw" | "preserve" | undefined;
    readonly preserveFunctions?: boolean | undefined;
  },
): ScrubResult<T> {
  const explicitSecrets = options?.explicitSecrets;
  const scrubControls = options?.scrubControls !== false;
  const onPrototypeKey = options?.onPrototypeKey ?? "strip";
  const onCircular = options?.onCircular ?? "throw";
  const preserveFunctions = options?.preserveFunctions !== false;

  const active = new WeakSet<object>();
  let visitedNodes = 0;
  let anyRedacted = false;
  let anyChanged = false;

  const walk = (node: unknown, depth: number, propName: string, parentKey: string): unknown => {
    if (node === null || node === undefined) return node;
    if (typeof node === "function") {
      return preserveFunctions ? node : undefined;
    }
    if (typeof node === "string") {
      const res = scrubStringLeaf(
        node,
        isWidgetExternalIdKey(propName, parentKey),
        scrubControls,
        explicitSecrets,
      );
      if (res.redacted) anyRedacted = true;
      if (res.value !== node) anyChanged = true;
      return res.value;
    }
    if (typeof node !== "object") {
      return node;
    }

    if (depth > MAX_SCRUB_DEPTH) {
      throw new PaymosStateError(
        `State payload exceeded maximum nesting depth (${MAX_SCRUB_DEPTH}).`,
      );
    }
    if (active.has(node)) {
      if (onCircular === "throw") {
        throw new PaymosStateError("Circular reference detected in Zustand Paymos state snapshot.");
      }
      return node;
    }

    visitedNodes += 1;
    if (visitedNodes > MAX_SCRUB_NODES) {
      throw new PaymosStateError(
        `State payload exceeded maximum node count (${MAX_SCRUB_NODES}).`,
      );
    }

    active.add(node);
    try {
      if (Array.isArray(node)) {
        let arrChanged = false;
        const out = new Array<unknown>(node.length);
        for (let i = 0; i < node.length; i += 1) {
          const item = node[i];
          const scrubbed = walk(item, depth + 1, "", propName);
          if (scrubbed !== item) arrChanged = true;
          out[i] = scrubbed;
        }
        if (arrChanged) anyChanged = true;
        return arrChanged ? out : node;
      }

      if (node instanceof Map) {
        let mapChanged = false;
        const outMap = new Map<unknown, unknown>();
        for (const [k, v] of node.entries()) {
          const scrubbedKey = walk(k, depth + 1, "", propName);
          if (scrubbedKey !== k) mapChanged = true;
          const keyStr = typeof scrubbedKey === "string" ? scrubbedKey : typeof k === "string" ? k : "";
          const rawKeyStr = typeof k === "string" ? k : "";
          let scrubbedVal: unknown;
          if (
            (SENSITIVE_FIELD_KEYS.has(toAsciiLowerCase(rawKeyStr)) ||
              SENSITIVE_FIELD_KEYS.has(toAsciiLowerCase(keyStr))) &&
            v !== undefined &&
            v !== null &&
            typeof v !== "function"
          ) {
            if (v !== REDACTED) {
              anyRedacted = true;
              mapChanged = true;
              anyChanged = true;
            }
            scrubbedVal = REDACTED;
          } else {
            scrubbedVal = walk(v, depth + 1, keyStr, propName);
            if (scrubbedVal !== v) mapChanged = true;
          }
          outMap.set(scrubbedKey, scrubbedVal);
        }
        if (mapChanged) anyChanged = true;
        return mapChanged ? outMap : node;
      }

      if (node instanceof Set) {
        let setChanged = false;
        const outSet = new Set<unknown>();
        for (const item of node.values()) {
          const scrubbed = walk(item, depth + 1, "", propName);
          if (scrubbed !== item) setChanged = true;
          outSet.add(scrubbed);
        }
        if (setChanged) anyChanged = true;
        return setChanged ? outSet : node;
      }

      if (node instanceof URL) {
        const href = node.href;
        const hrefRes = scrubStringLeaf(href, false, scrubControls, explicitSecrets);
        const hadUserinfo = node.username.length > 0 || node.password.length > 0;
        if (hrefRes.redacted || hadUserinfo) {
          anyRedacted = true;
        }
        if (hrefRes.value !== href || hadUserinfo) {
          try {
            const parsedScrubbed = new URL(hrefRes.value);
            if (hadUserinfo) {
              // Unconditionally clear userinfo so "%5BREDACTED%5D" is never left in URL.username/password,
              // guaranteeing Object.is(getState(), getState()) referential stability on subsequent reads.
              parsedScrubbed.username = "";
              parsedScrubbed.password = "";
            }
            if (parsedScrubbed.href === href && !hadUserinfo) {
              return node;
            }
            anyChanged = true;
            return parsedScrubbed;
          } catch {
            const cloned = new URL(href);
            cloned.username = "";
            cloned.password = "";
            const pathRes = scrubStringLeaf(cloned.pathname, false, scrubControls, explicitSecrets);
            const searchRes = scrubStringLeaf(cloned.search, false, scrubControls, explicitSecrets);
            const hashRes = scrubStringLeaf(cloned.hash, false, scrubControls, explicitSecrets);
            anyChanged = true;
            try {
              cloned.pathname = pathRes.value;
              cloned.search = searchRes.value;
              cloned.hash = hashRes.value;
              return cloned;
            } catch {
              return hrefRes.value;
            }
          }
        }
        return node;
      }

      if (typeof URLSearchParams !== "undefined" && node instanceof URLSearchParams) {
        let paramsChanged = false;
        const entries: Array<readonly [string, string]> = [];
        for (const [k, v] of node.entries()) {
          const kRes = scrubStringLeaf(k, false, scrubControls, explicitSecrets);
          if (kRes.redacted || kRes.value !== k) {
            anyRedacted = true;
            paramsChanged = true;
          }
          const lowerK = toAsciiLowerCase(k);
          const lowerTargetK = toAsciiLowerCase(kRes.value);
          let nextVal: string;
          if (SENSITIVE_FIELD_KEYS.has(lowerK) || SENSITIVE_FIELD_KEYS.has(lowerTargetK)) {
            if (v !== REDACTED) {
              anyRedacted = true;
              paramsChanged = true;
            }
            nextVal = REDACTED;
          } else {
            const vRes = scrubStringLeaf(v, false, scrubControls, explicitSecrets);
            if (vRes.redacted) anyRedacted = true;
            if (vRes.value !== v) paramsChanged = true;
            nextVal = vRes.value;
          }
          entries.push([kRes.value, nextVal]);
        }
        if (!paramsChanged) {
          return node;
        }
        anyChanged = true;
        const outParams = new URLSearchParams();
        for (const [nk, nv] of entries) {
          outParams.append(nk, nv);
        }
        return outParams;
      }

      if (typeof Headers !== "undefined" && node instanceof Headers) {
        let headersChanged = false;
        const entries: Array<readonly [string, string]> = [];
        for (const [k, v] of node.entries()) {
          const lowerK = toAsciiLowerCase(k);
          let nextVal: string;
          if (
            SENSITIVE_FIELD_KEYS.has(lowerK) ||
            lowerK === "authorization" ||
            lowerK === "proxy-authorization" ||
            lowerK === "x-webhook-signature" ||
            lowerK === "cookie" ||
            lowerK === "set-cookie" ||
            lowerK === ["x", "api", "key"].join("-") ||
            lowerK === "x-auth-token" ||
            lowerK === "x-access-token"
          ) {
            if (v !== REDACTED) {
              anyRedacted = true;
              headersChanged = true;
            }
            nextVal = REDACTED;
          } else {
            const vRes = scrubStringLeaf(v, false, scrubControls, explicitSecrets);
            if (vRes.redacted) anyRedacted = true;
            if (vRes.value !== v) headersChanged = true;
            nextVal = vRes.value;
          }
          entries.push([k, nextVal]);
        }
        if (!headersChanged) {
          return node;
        }
        anyChanged = true;
        const outHeaders = new Headers();
        for (const [nk, nv] of entries) {
          outHeaders.append(nk, nv);
        }
        return outHeaders;
      }

      if (node instanceof Error) {
        let errChanged = false;
        const nameRes = scrubStringLeaf(node.name, false, scrubControls, explicitSecrets);
        if (nameRes.redacted) anyRedacted = true;
        if (nameRes.value !== node.name) errChanged = true;

        const msgRes = scrubStringLeaf(node.message, false, scrubControls, explicitSecrets);
        if (msgRes.redacted) anyRedacted = true;
        if (msgRes.value !== node.message) errChanged = true;

        let scrubbedStack: string | undefined;
        if (typeof node.stack === "string") {
          const stackRes = scrubStringLeaf(node.stack, false, scrubControls, explicitSecrets);
          if (stackRes.redacted) anyRedacted = true;
          if (stackRes.value !== node.stack) errChanged = true;
          scrubbedStack = stackRes.value;
        }

        const hasCause = Object.prototype.hasOwnProperty.call(node, "cause");
        let scrubbedCause: unknown = undefined;
        if (hasCause) {
          const rawCause = (node as Error & { cause?: unknown }).cause;
          scrubbedCause = walk(rawCause, depth + 1, "cause", propName);
          if (scrubbedCause !== rawCause) errChanged = true;
        }

        const ownNames = Object.getOwnPropertyNames(node);
        const extraEntries: Array<{
          readonly key: string;
          readonly value: unknown;
          readonly enumerable: boolean;
        }> = [];
        for (const ownKey of ownNames) {
          if (ownKey === "name" || ownKey === "message" || ownKey === "stack" || ownKey === "cause") {
            continue;
          }
          if (FORBIDDEN_PROTO_KEYS.has(ownKey)) {
            if (onPrototypeKey === "throw") {
              throw new PaymosStateError(`Forbidden prototype key "${ownKey}" in state payload.`);
            }
            errChanged = true;
            anyChanged = true;
            continue;
          }
          const keyRes = scrubStringLeaf(ownKey, false, scrubControls, explicitSecrets);
          if (keyRes.redacted || keyRes.value !== ownKey) {
            anyRedacted = true;
            errChanged = true;
            anyChanged = true;
          }
          const targetKey = keyRes.value;
          if (FORBIDDEN_PROTO_KEYS.has(targetKey)) {
            if (onPrototypeKey === "throw") {
              throw new PaymosStateError(`Forbidden prototype key "${targetKey}" in state payload.`);
            }
            errChanged = true;
            anyChanged = true;
            continue;
          }
          const desc = Object.getOwnPropertyDescriptor(node, ownKey);
          const enumerable = desc ? desc.enumerable === true : true;
          const rawVal = (node as unknown as Record<string, unknown>)[ownKey];
          const lowerRaw = toAsciiLowerCase(ownKey);
          const lowerTarget = toAsciiLowerCase(targetKey);
          let scrubbedVal: unknown;
          if (
            (SENSITIVE_FIELD_KEYS.has(lowerRaw) || SENSITIVE_FIELD_KEYS.has(lowerTarget)) &&
            rawVal !== undefined &&
            rawVal !== null &&
            typeof rawVal !== "function"
          ) {
            if (rawVal !== REDACTED) {
              anyRedacted = true;
              errChanged = true;
              anyChanged = true;
            }
            scrubbedVal = REDACTED;
          } else {
            scrubbedVal = walk(rawVal, depth + 1, targetKey, propName);
            if (scrubbedVal !== rawVal) errChanged = true;
          }
          extraEntries.push({ key: targetKey, value: scrubbedVal, enumerable });
        }

        if (!errChanged) {
          return node;
        }
        anyChanged = true;
        const cloned =
          node instanceof RangeError
            ? new RangeError(msgRes.value)
            : node instanceof TypeError
              ? new TypeError(msgRes.value)
              : node instanceof SyntaxError
                ? new SyntaxError(msgRes.value)
                : node instanceof URIError
                  ? new URIError(msgRes.value)
                  : new Error(msgRes.value);
        cloned.name = nameRes.value;
        if (scrubbedStack !== undefined) {
          cloned.stack = scrubbedStack;
        }
        if (hasCause) {
          const causeDesc = Object.getOwnPropertyDescriptor(node, "cause");
          Object.defineProperty(cloned, "cause", {
            value: scrubbedCause,
            writable: true,
            enumerable: causeDesc ? causeDesc.enumerable === true : false,
            configurable: true,
          });
        }
        for (const entry of extraEntries) {
          Object.defineProperty(cloned, entry.key, {
            value: entry.value,
            writable: true,
            enumerable: entry.enumerable,
            configurable: true,
          });
        }
        return cloned;
      }

      if (!isPlainObject(node)) {
        return node;
      }

      let objChanged = false;
      const keys = Object.keys(node);
      const ownNames = Object.getOwnPropertyNames(node);
      const nonEnumEntries: Array<{ readonly key: string; readonly value: unknown }> = [];
      if (ownNames.length !== keys.length) {
        const enumKeySet = new Set(keys);
        for (const name of ownNames) {
          if (enumKeySet.has(name)) continue;
          if (FORBIDDEN_PROTO_KEYS.has(name)) {
            if (onPrototypeKey === "throw") {
              throw new PaymosStateError(`Forbidden prototype key "${name}" in state payload.`);
            }
            objChanged = true;
            anyChanged = true;
            continue;
          }
          const keyRes = scrubStringLeaf(name, false, scrubControls, explicitSecrets);
          if (keyRes.redacted || keyRes.value !== name) {
            anyRedacted = true;
            objChanged = true;
            anyChanged = true;
          }
          const targetKey = keyRes.value;
          if (FORBIDDEN_PROTO_KEYS.has(targetKey)) {
            if (onPrototypeKey === "throw") {
              throw new PaymosStateError(`Forbidden prototype key "${targetKey}" in state payload.`);
            }
            objChanged = true;
            anyChanged = true;
            continue;
          }
          const desc = Object.getOwnPropertyDescriptor(node, name);
          if (!desc || !("value" in desc)) {
            continue;
          }
          const val = desc.value;
          const lowerRaw = toAsciiLowerCase(name);
          const lowerTarget = toAsciiLowerCase(targetKey);
          if (
            (SENSITIVE_FIELD_KEYS.has(lowerRaw) || SENSITIVE_FIELD_KEYS.has(lowerTarget)) &&
            val !== undefined &&
            val !== null &&
            typeof val !== "function"
          ) {
            if (val !== REDACTED) {
              anyRedacted = true;
              objChanged = true;
              anyChanged = true;
            }
            nonEnumEntries.push({ key: targetKey, value: REDACTED });
            continue;
          }
          const scrubbed = walk(val, depth + 1, targetKey, propName);
          if (scrubbed !== val) {
            objChanged = true;
            anyChanged = true;
          }
          nonEnumEntries.push({ key: targetKey, value: scrubbed });
        }
      }

      const out: Record<string, unknown> = {};

      for (const key of keys) {
        if (FORBIDDEN_PROTO_KEYS.has(key)) {
          if (onPrototypeKey === "throw") {
            throw new PaymosStateError(`Forbidden prototype key "${key}" in state payload.`);
          }
          objChanged = true;
          anyChanged = true;
          continue;
        }

        const keyRes = scrubStringLeaf(key, false, scrubControls, explicitSecrets);
        if (keyRes.redacted || keyRes.value !== key) {
          anyRedacted = true;
          objChanged = true;
          anyChanged = true;
        }
        const targetKey = keyRes.value;
        if (FORBIDDEN_PROTO_KEYS.has(targetKey)) {
          if (onPrototypeKey === "throw") {
            throw new PaymosStateError(`Forbidden prototype key "${targetKey}" in state payload.`);
          }
          objChanged = true;
          anyChanged = true;
          continue;
        }

        const val = node[key];
        const lowerKey = toAsciiLowerCase(key);
        const lowerTargetKey = toAsciiLowerCase(targetKey);

        if (
          (SENSITIVE_FIELD_KEYS.has(lowerKey) || SENSITIVE_FIELD_KEYS.has(lowerTargetKey)) &&
          val !== undefined &&
          val !== null &&
          typeof val !== "function"
        ) {
          if (val !== REDACTED) {
            anyRedacted = true;
            objChanged = true;
            anyChanged = true;
          }
          Object.defineProperty(out, targetKey, {
            value: REDACTED,
            writable: true,
            enumerable: true,
            configurable: true,
          });
          continue;
        }

        const scrubbed = walk(val, depth + 1, targetKey, propName);
        if (scrubbed !== val) {
          objChanged = true;
          anyChanged = true;
        }
        Object.defineProperty(out, targetKey, {
          value: scrubbed,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      }

      if (objChanged && nonEnumEntries.length > 0) {
        for (const entry of nonEnumEntries) {
          if (!Object.prototype.hasOwnProperty.call(out, entry.key)) {
            Object.defineProperty(out, entry.key, {
              value: entry.value,
              writable: true,
              enumerable: false,
              configurable: true,
            });
          }
        }
      }

      return objChanged ? out : node;
    } finally {
      active.delete(node);
    }
  };

  const value = walk(input, 0, "", "") as T;
  return { value, redacted: anyRedacted, changed: anyChanged };
}

/**
 * Zustand v4/v5 `StateCreator` middleware that intercepts `set`, `setState`,
 * `getState`, and `subscribe` payloads, automatically scrubbing Paymos credentials
 * (`sk_*`, `rk_*`, `pk_*`, `rs_*`, `whsec_*`), `Authorization`, `HMAC-SHA256`,
 * `X-Webhook-Signature`, URL userinfo, and ANSI/VT500 bypasses while keeping
 * store actions intact.
 */
export function paymosRedactingMiddleware<T>(
  config: ZustandStateCreator<T, T>,
  options: PaymosRedactingMiddlewareOptions = {},
): ZustandStateCreator<T, T> {
  if (typeof config !== "function") {
    throw new TypeError("paymosRedactingMiddleware requires a Zustand state creator function.");
  }
  const explicitSecrets = options.explicitSecrets ? Object.freeze([...options.explicitSecrets]) : undefined;
  const scrubControls = options.scrubControls !== false;
  const onPrototypeKey = options.onPrototypeKey ?? "strip";
  const onCircular = options.onCircular ?? "throw";

  const scrub = <U>(val: U): U =>
    scrubPaymosStateValue(val, {
      explicitSecrets,
      scrubControls,
      onPrototypeKey,
      onCircular,
      preserveFunctions: true,
    }).value;

  return (set, get, api) => {
    const rawSetState = api.setState;
    const rawGetState = api.getState;
    const rawSubscribe = api.subscribe;
    const rawGetInitialState = api.getInitialState;

    const wrappedSet = ((
      partial: T | Partial<T> | ((state: T) => T | Partial<T>),
      replace?: boolean,
    ) => {
      if (typeof partial === "function") {
        const updater = partial as (state: T) => T | Partial<T>;
        if (replace === true) {
          set((state) => scrub(updater(state)) as T, true);
        } else {
          set((state) => scrub(updater(state)));
        }
        return;
      }
      const cleanPartial = scrub(partial);
      if (replace === true) {
        set(cleanPartial as T, true);
      } else {
        set(cleanPartial);
      }
    }) as ZustandSetState<T>;

    const wrappedSetState = ((
      partial: T | Partial<T> | ((state: T) => T | Partial<T>),
      replace?: boolean,
    ) => {
      if (typeof partial === "function") {
        const updater = partial as (state: T) => T | Partial<T>;
        if (replace === true) {
          rawSetState((state) => scrub(updater(state)) as T, true);
        } else {
          rawSetState((state) => scrub(updater(state)));
        }
        return;
      }
      const cleanPartial = scrub(partial);
      if (replace === true) {
        rawSetState(cleanPartial as T, true);
      } else {
        rawSetState(cleanPartial);
      }
    }) as ZustandSetState<T>;

    const wrappedGetState = (): T => scrub(rawGetState());

    const wrappedSubscribe = (listener: ZustandSubscribeListener<T>): (() => void) => {
      return rawSubscribe((nextState, prevState) => {
        listener(scrub(nextState), scrub(prevState));
      });
    };

    api.setState = wrappedSetState;
    api.getState = wrappedGetState;
    api.subscribe = wrappedSubscribe;
    if (typeof rawGetInitialState === "function") {
      api.getInitialState = () => scrub(rawGetInitialState());
    }

    const initialState = config(wrappedSet, () => scrub(get()), api);
    return scrub(initialState);
  };
}

function validateStorageKeyName(name: unknown): string {
  if (
    typeof name !== "string" ||
    name.length === 0 ||
    name.length > 256 ||
    !isWellFormedUtf8String(name) ||
    containsControlChar(name) ||
    FORBIDDEN_PROTO_KEYS.has(name)
  ) {
    throw new PaymosStateError("Storage key name must be a non-empty valid UTF-8 string.");
  }
  return name;
}

function validateSafeStorageOptions(options: PaymosSafeStorageOptions): {
  readonly maxBytes: number;
  readonly explicitSecrets: readonly (string | null | undefined)[] | undefined;
  readonly onSecret: "scrub" | "reject";
} {
  const maxBytes = options.maxBytes ?? MAX_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 64 || maxBytes > MAX_PAYLOAD_BYTES) {
    throw new RangeError(`maxBytes must be an integer between 64 and ${MAX_PAYLOAD_BYTES}.`);
  }
  const onSecret = options.onSecret ?? "scrub";
  if (onSecret !== "scrub" && onSecret !== "reject") {
    throw new RangeError('onSecret must be "scrub" or "reject".');
  }
  const explicitSecrets = options.explicitSecrets
    ? Object.freeze([...options.explicitSecrets])
    : undefined;
  return { maxBytes, explicitSecrets, onSecret };
}

function isPromiseLike<T>(value: unknown): value is PromiseLike<T> {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

function assertNoCircularInValue(value: unknown): void {
  const active = new WeakSet<object>();
  let visited = 0;

  const walk = (node: unknown, depth: number): void => {
    if (node === null || node === undefined || typeof node !== "object") return;
    if (depth > MAX_SCRUB_DEPTH) {
      throw new PaymosStateError(
        `Persisted state exceeded maximum nesting depth (${MAX_SCRUB_DEPTH}).`,
      );
    }
    if (active.has(node)) {
      throw new PaymosStateError("Cannot persist circular Zustand state snapshot.");
    }
    visited += 1;
    if (visited > MAX_SCRUB_NODES) {
      throw new PaymosStateError(
        `Persisted state exceeded maximum node count (${MAX_SCRUB_NODES}).`,
      );
    }
    active.add(node);
    try {
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i += 1) walk(node[i], depth + 1);
      } else if (node instanceof Map) {
        for (const [k, v] of node.entries()) {
          walk(k, depth + 1);
          walk(v, depth + 1);
        }
      } else if (node instanceof Set) {
        for (const item of node.values()) {
          walk(item, depth + 1);
        }
      } else {
        for (const key of Object.getOwnPropertyNames(node)) {
          if (FORBIDDEN_PROTO_KEYS.has(key)) {
            throw new PaymosStateError(`Forbidden prototype key "${key}" in persisted state.`);
          }
          walk((node as Record<string, unknown>)[key], depth + 1);
        }
      }
    } finally {
      active.delete(node);
    }
  };

  walk(value, 0);
}

function sanitizeJsonSnapshotForStorage(
  rawValue: unknown,
  maxBytes: number,
  explicitSecrets: readonly (string | null | undefined)[] | undefined,
  onSecret: "scrub" | "reject",
): string {
  let rawJson: string;
  if (typeof rawValue === "string") {
    rawJson = rawValue;
  } else if (rawValue !== null && typeof rawValue === "object") {
    assertNoCircularInValue(rawValue);
    try {
      rawJson = JSON.stringify(rawValue);
    } catch {
      throw new PaymosStateError("Failed to serialize Zustand state snapshot.");
    }
  } else {
    throw new PaymosStateError("Persisted storage value must be a JSON string.");
  }

  if (getUtf8ByteLengthBounded(rawJson, maxBytes) > maxBytes) {
    throw new PaymosStateError(
      `Persisted Zustand state snapshot exceeds maximum allowed size (${maxBytes} bytes).`,
    );
  }

  const parsed = parseStrictJsonValue(rawJson, maxBytes);
  if (!parsed.ok) {
    if (parsed.reason === "unsafe_json_payload") {
      throw new PaymosStateError(
        "Persisted Zustand state contains forbidden prototype-polluting keys (__proto__, constructor, prototype).",
      );
    }
    if (parsed.reason === "payload_too_large") {
      throw new PaymosStateError(
        `Persisted Zustand state snapshot exceeds maximum allowed size (${maxBytes} bytes).`,
      );
    }
    throw new PaymosStateError(`Refusing to persist invalid state snapshot: ${parsed.message}`);
  }

  const scrubbed = scrubPaymosStateValue(parsed.value, {
    explicitSecrets,
    scrubControls: true,
    onPrototypeKey: "throw",
    onCircular: "throw",
    preserveFunctions: false,
  });

  if (onSecret === "reject" && scrubbed.redacted) {
    throw new PaymosStateError(
      "Refusing to persist raw Paymos credentials or secrets into browser storage.",
    );
  }

  const serialized = JSON.stringify(scrubbed.value);
  if (getUtf8ByteLengthBounded(serialized, maxBytes) > maxBytes) {
    throw new PaymosStateError(
      `Sanitized Zustand state snapshot exceeds maximum allowed size (${maxBytes} bytes).`,
    );
  }

  return serialized;
}

function sanitizeJsonSnapshotFromStorage(
  rawValue: string | null,
  maxBytes: number,
  explicitSecrets: readonly (string | null | undefined)[] | undefined,
): string | null {
  if (rawValue === null || rawValue === undefined) return null;
  if (typeof rawValue !== "string") return null;
  if (getUtf8ByteLengthBounded(rawValue, maxBytes) > maxBytes) return null;

  const parsed = parseStrictJsonValue(rawValue, maxBytes);
  if (!parsed.ok) {
    return null;
  }

  try {
    const scrubbed = scrubPaymosStateValue(parsed.value, {
      explicitSecrets,
      scrubControls: true,
      onPrototypeKey: "throw",
      onCircular: "throw",
      preserveFunctions: false,
    });
    return JSON.stringify(scrubbed.value);
  } catch {
    return null;
  }
}

/**
 * Wraps a browser or async `StateStorage` (`localStorage`, `sessionStorage`, AsyncStorage,
 * or custom adapter) for `zustand/middleware`'s `persist` (`createJSONStorage(() => createPaymosSafeStorage(baseStorage))`):
 * - Refuses to persist raw Paymos secrets (scrubs strings on `setItem` & `getItem`, or throws when `onSecret: "reject"`).
 * - Guards against prototype pollution (`__proto__`, `constructor`, `prototype`) on both write and hydrate.
 * - Rejects circular or oversized (`> maxBytes`, default `1 MiB`) state snapshots cleanly.
 */
export function createPaymosSafeStorage(
  baseStorage: ZustandStateStorage,
  options: PaymosSafeStorageOptions = {},
): ZustandStateStorage {
  if (
    !baseStorage ||
    typeof baseStorage !== "object" ||
    typeof baseStorage.getItem !== "function" ||
    typeof baseStorage.setItem !== "function" ||
    typeof baseStorage.removeItem !== "function"
  ) {
    throw new TypeError(
      "createPaymosSafeStorage requires a StateStorage object with getItem, setItem, and removeItem.",
    );
  }

  const { maxBytes, explicitSecrets, onSecret } = validateSafeStorageOptions(options);

  return Object.freeze({
    getItem(name: string): string | null | Promise<string | null> {
      const safeName = validateStorageKeyName(name);
      let raw: string | null | Promise<string | null>;
      try {
        raw = baseStorage.getItem(safeName);
      } catch {
        return null;
      }
      if (isPromiseLike<string | null>(raw)) {
        return Promise.resolve(raw).then(
          (resolved) => sanitizeJsonSnapshotFromStorage(resolved, maxBytes, explicitSecrets),
          () => null,
        );
      }
      return sanitizeJsonSnapshotFromStorage(raw, maxBytes, explicitSecrets);
    },

    setItem(name: string, value: string): unknown | Promise<unknown> {
      const safeName = validateStorageKeyName(name);
      const sanitized = sanitizeJsonSnapshotForStorage(value, maxBytes, explicitSecrets, onSecret);
      return baseStorage.setItem(safeName, sanitized);
    },

    removeItem(name: string): unknown | Promise<unknown> {
      const safeName = validateStorageKeyName(name);
      return baseStorage.removeItem(safeName);
    },
  });
}

/**
 * Direct `PersistStorage<S>` adapter for Zustand `persist(creator, { name, storage: createPaymosPersistStorage(baseStorage) })`.
 * Validates circular references, prototype pollution, raw secrets, and the `1 MiB` cap
 * BEFORE serialization and on hydration.
 */
export function createPaymosPersistStorage<S>(
  baseStorage: ZustandStateStorage,
  options: PaymosSafeStorageOptions = {},
): ZustandPersistStorage<S> {
  const safeStringStorage = createPaymosSafeStorage(baseStorage, options);
  const { maxBytes, explicitSecrets, onSecret } = validateSafeStorageOptions(options);

  const decodeStorageValue = (raw: string | null): ZustandStorageValue<S> | null => {
    if (raw === null) return null;
    const parsed = parseStrictJsonValue(raw, maxBytes);
    if (!parsed.ok || parsed.value === null || typeof parsed.value !== "object" || Array.isArray(parsed.value)) {
      return null;
    }
    return parsed.value as ZustandStorageValue<S>;
  };

  return Object.freeze({
    getItem(name: string): ZustandStorageValue<S> | null | Promise<ZustandStorageValue<S> | null> {
      const res = safeStringStorage.getItem(name);
      if (isPromiseLike<string | null>(res)) {
        return Promise.resolve(res).then(decodeStorageValue, () => null);
      }
      return decodeStorageValue(res);
    },

    setItem(name: string, value: ZustandStorageValue<S>): unknown | Promise<unknown> {
      const safeName = validateStorageKeyName(name);
      assertNoCircularInValue(value);
      const sanitized = sanitizeJsonSnapshotForStorage(value, maxBytes, explicitSecrets, onSecret);
      return baseStorage.setItem(safeName, sanitized);
    },

    removeItem(name: string): unknown | Promise<unknown> {
      return safeStringStorage.removeItem(name);
    },
  });
}
