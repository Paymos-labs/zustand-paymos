import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

function walkFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

test("dual ESM and CJS exports load identically for both default and /server entrypoints", async () => {
  const esmMain = await import("../dist/esm/index.js");
  const cjsMain = require("../dist/cjs/index.cjs");
  assert.equal(typeof esmMain.createPaymosInvoiceSlice, "function");
  assert.equal(typeof cjsMain.createPaymosInvoiceSlice, "function");
  assert.equal(typeof esmMain.paymosRedactingMiddleware, "function");
  assert.equal(typeof cjsMain.paymosRedactingMiddleware, "function");
  assert.equal(typeof esmMain.createPaymosSafeStorage, "function");
  assert.equal(typeof cjsMain.createPaymosSafeStorage, "function");
  assert.equal(esmMain.PAYMOS_API_BASE_URL, cjsMain.PAYMOS_API_BASE_URL);

  const esmServer = await import("../dist/esm/server.js");
  const cjsServer = require("../dist/cjs/server.cjs");
  assert.equal(typeof esmServer.PaymosMerchantSigner, "function");
  assert.equal(typeof cjsServer.PaymosMerchantSigner, "function");
  assert.equal(typeof esmServer.PaymosBffServerClient, "function");
  assert.equal(typeof cjsServer.PaymosBffServerClient, "function");
  assert.equal(typeof esmServer.verifyPaymosWebhook, "function");
  assert.equal(typeof cjsServer.verifyPaymosWebhook, "function");
  assert.equal(typeof esmServer.createPaymosWebhookMiddleware, "function");
  assert.equal(typeof cjsServer.createPaymosWebhookMiddleware, "function");
});

test("package.json has zero runtime dependencies, optional zustand peer, and browser entrypoint has zero Node built-ins", () => {
  const pkg = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8"));
  assert.equal(pkg.name, "zustand-paymos");
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.peerDependencies.zustand, "^4.5.0 || ^5.0.0");
  assert.equal(pkg.peerDependenciesMeta.zustand.optional, true);

  const browserFiles = new Set([
    "index.js",
    "index.cjs",
    "index.d.ts",
    "index.d.cts",
    "catalog.js",
    "checkoutUrl.js",
    "middleware.js",
    "problemDetails.js",
    "reconcile.js",
    "redactor.js",
    "slice.js",
    "types.js",
    "zustandTypes.js",
  ]);

  const distFiles = walkFiles(resolve(rootDir, "dist"));
  assert.equal(distFiles.filter((f) => f.endsWith(".map")).length, 0);

  for (const file of distFiles) {
    const src = readFileSync(file, "utf8");
    const codeOnly = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
    assert.equal(
      /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']zustand(?:\/|["'])/.test(codeOnly),
      false,
      `Unexpected zustand import in ${file}`,
    );
    if (browserFiles.has(basename(file))) {
      assert.equal(
        /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']node:/.test(codeOnly),
        false,
        `Forbidden node:* import in browser module ${file}`,
      );
      assert.equal(
        /\b(?:Buffer|process)\b/.test(codeOnly),
        false,
        `Forbidden Buffer/process reference in browser module ${file}`,
      );
    }
  }
});
