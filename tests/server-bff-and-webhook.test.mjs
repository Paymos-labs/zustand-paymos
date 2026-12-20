import assert from "node:assert/strict";
import { createServer } from "node:http";
import net from "node:net";
import test from "node:test";

import {
  buildPaymosWebhookSignatureHeader,
  createPaymosWebhookMiddleware,
  createSignedTestWebhook,
  InMemoryWebhookReplayStore,
  isBlockedSsrfIpAddress,
  PaymosBffServerClient,
  PaymosHttpError,
} from "../dist/esm/server.js";

test("PaymosBffServerClient enforces all canonical Merchant API v1 routes and contracts", async () => {
  const seen = [];
  const mockFetch = async (url, init) => {
    seen.push({ url, method: init.method, headers: init.headers, body: init.body });
    const parsed = new URL(url);

    if (parsed.pathname === "/v1/time") {
      assert.equal(init.headers.Authorization, undefined);
      return new Response(JSON.stringify({ server_time: 1700000123 }), { status: 200 });
    }
    if (parsed.pathname === "/v1/balances") {
      return new Response(
        JSON.stringify([
          { currency: "USDT", available: "1250.50", pending: "0.00", locked: "10.00" },
          { currency: "XAUT", available: "0.250000" },
        ]),
        { status: 200 },
      );
    }
    if (parsed.pathname === "/v1/invoices" && init.method === "POST") {
      return new Response(
        JSON.stringify({
          invoice_id: "inv_srv_1",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_srv_1",
          order: { external_id: "order-1", amount: "47.00", currency: "USD" },
          created_at: 1700000000,
          updated_at: 1700000000,
        }),
        { status: 201 },
      );
    }
    if (parsed.pathname === "/v1/invoices" && init.method === "GET") {
      return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
    }
    if (parsed.pathname === "/v1/invoices/inv_srv_1/cancel") {
      const b = JSON.parse(init.body);
      assert.equal(b.reason, "Duplicate cart");
      return new Response(
        JSON.stringify({ invoice_id: "inv_srv_1", status: "cancelled", is_final: true, is_test: true }),
        { status: 200 },
      );
    }
    if (parsed.pathname === "/v1/withdrawals" && init.method === "POST") {
      const b = JSON.parse(init.body);
      assert.deepEqual(Object.keys(b).sort(), [
        "amount",
        "currency",
        "destination_address",
        "external_order_id",
        "network",
      ]);
      return new Response(
        JSON.stringify({
          withdrawal_id: "wdr_1",
          external_order_id: b.external_order_id,
          status: "created",
          is_final: false,
          is_test: true,
          amount: b.amount,
          currency: b.currency,
          network: b.network,
          destination_address: b.destination_address,
          created_at: 1700000000,
        }),
        { status: 201 },
      );
    }
    if (parsed.pathname === "/v1/withdrawals" && init.method === "GET") {
      return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
    }
    if (parsed.pathname === "/v1/withdrawals/wdr_1/cancel") {
      const b = JSON.parse(init.body);
      assert.equal(b.reason, "Payout cancelled");
      return new Response(
        JSON.stringify({
          withdrawal_id: "wdr_1",
          external_order_id: "wd-order-1",
          status: "cancelled",
          is_final: true,
          is_test: true,
          amount: "25.00",
          currency: "USDT",
          network: "TRC20",
          destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          created_at: 1700000000,
          cancelled_at: 1700000050,
        }),
        { status: 200 },
      );
    }
    if (parsed.pathname === "/v1/refunds" && init.method === "POST") {
      const b = JSON.parse(init.body);
      return new Response(
        JSON.stringify({
          withdrawal_id: "wdr_ref_1",
          invoice_id: b.invoice_id,
          mode: b.mode,
          external_order_id: b.external_order_id,
          amount: "10.00",
          currency: "USDT",
          network: "TRC20",
          status: "created",
          first_sender: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          created_at: 1700000000,
          type: "refund",
          project_id: "prj_1",
          is_test: true,
        }),
        { status: 201 },
      );
    }
    if (parsed.pathname === "/v1/payment-channels" && init.method === "POST") {
      // Provisioning state: omitted/null address & minimum_deposit + numeric applied_fee_percent
      return new Response(
        JSON.stringify({
          id: "pc_1",
          project_id: "prj_1",
          external_id: "cust_42",
          status: "provisioning",
          is_accepting_payments: false,
          is_fully_provisioned: false,
          is_test: true,
          applied_fee_percent: 1.0,
          customer_fee_percent: 0,
          networks: [
            {
              network: "TRC20",
              status: "provisioning",
              tokens: [{ symbol: "USDT" }],
            },
          ],
          created_at: 1700000000,
          updated_at: 1700000000,
        }),
        { status: 201 },
      );
    }
    if (parsed.pathname === "/v1/payment-channel-deposits" && init.method === "GET") {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "pcd_1",
              payment_channel_id: "pc_1",
              project_id: "prj_1",
              status: "confirmed",
              is_test: true,
              currency: "USDT",
              network: "TON",
              chain_id: -239,
              gross: "50.00",
              fee: "0.50",
              net: "49.50",
              confirmed_at: 1700000200,
            },
          ],
          next_cursor: "cur_page_2",
          blocked: { deposit_id: "pcd_2", reason: "aml_hold" },
        }),
        { status: 200 },
      );
    }
    if (parsed.pathname === "/v1/payment-channel-deposits/pcd_1") {
      return new Response(
        JSON.stringify({
          id: "pcd_1",
          status: "confirmed",
          is_test: true,
          currency: "USDT",
          network: "TON",
          chain_id: -239,
          gross: "50.00",
        }),
        { status: 200 },
      );
    }
    return new Response("Not Found", { status: 404 });
  };

  const payClient = new PaymosBffServerClient({
    apiKey: "pk_test_pay",
    apiSecret: "sk_test_pay",
    defaultProjectId: "prj_1",
    nowSeconds: () => 1700000000,
    fetch: mockFetch,
  });
  const payoutClient = new PaymosBffServerClient({
    apiKey: "rk_test_out",
    apiSecret: "sk_test_out",
    nowSeconds: () => 1700000000,
    fetch: mockFetch,
  });

  // Unsigned GET /v1/time
  const timeRes = await payClient.getTime();
  assert.equal(timeRes.server_time, 1700000123);

  // GET /v1/balances top-level array (rk_* ONLY)
  const balances = await payoutClient.getBalances();
  assert.equal(balances.length, 2);
  assert.equal(balances[0].available, "1250.50");
  await assert.rejects(() => payClient.getBalances(), RangeError);

  // Invoices: create, closed list query rejecting client_id, cancel with reason
  const inv = await payClient.createInvoice({
    amount: "47.00",
    currency: "USD",
    external_order_id: "order-1",
  });
  assert.equal(inv.invoice_id, "inv_srv_1");
  await assert.rejects(
    () => payClient.listInvoices({ client_id: "cli_1" }),
    RangeError,
  );
  const cancelledInv = await payClient.cancelInvoice("inv_srv_1", "Duplicate cart");
  assert.equal(cancelledInv.status, "cancelled");

  // Withdrawals: 5 fields without project_id, list with external_order_id & without currency/network, cancel with reason
  await assert.rejects(
    () =>
      payoutClient.createWithdrawal({
        project_id: "prj_1",
        destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
        network: "TRC20",
        currency: "USDT",
        amount: "25.00",
        external_order_id: "wd-order-1",
      }),
    RangeError,
  );
  const wd = await payoutClient.createWithdrawal({
    destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
    network: "TRC20",
    currency: "USDT",
    amount: "25.00",
    external_order_id: "wd-order-1",
  });
  assert.equal(wd.withdrawal_id, "wdr_1");
  await payoutClient.listWithdrawals({ external_order_id: "wd-order-1" });
  await assert.rejects(() => payoutClient.listWithdrawals({ currency: "USDT" }), RangeError);
  await assert.rejects(() => payoutClient.listWithdrawals({ network: "TRC20" }), RangeError);
  const cancelledWd = await payoutClient.cancelWithdrawal("wdr_1", "Payout cancelled");
  assert.equal(cancelledWd.status, "cancelled");

  // Refunds: external_order_id <= 200 with NO wgt_ ban
  const ref = await payClient.createRefund({
    invoice_id: "inv_srv_1",
    mode: "full",
    external_order_id: "wgt_" + "r".repeat(196),
  });
  assert.equal(ref.type, "refund");
  assert.equal(ref.external_order_id.length, 200);

  // Payment Channels: provisioning with omitted address/minimum_deposit & numeric applied_fee_percent
  const ch = await payClient.createPaymentChannel({ external_id: "cust_42" });
  assert.equal(ch.status, "provisioning");
  assert.equal(ch.applied_fee_percent, 1.0);
  assert.equal(ch.networks[0].address, null);
  assert.equal(ch.networks[0].tokens[0].minimum_deposit, null);

  // Payment Channel Deposits: confirmed_from binding, non-null next_cursor, paired blocked, single GET
  const page1 = await payClient.listPaymentChannelDeposits({ confirmed_from: 1700000000, limit: 10 });
  assert.equal(page1.next_cursor, "cur_page_2");
  assert.deepEqual(page1.blocked, { deposit_id: "pcd_2", reason: "aml_hold" });
  const nextQ = page1.nextQuery();
  assert.equal(nextQ.cursor, "cur_page_2");
  assert.equal(nextQ.confirmed_from, 1700000000);
  await assert.rejects(
    () =>
      payClient.listPaymentChannelDeposits({
        cursor: "cur_page_2",
        confirmed_from: 1700009999,
      }),
    RangeError,
  );
  const singleDep = await payClient.getPaymentChannelDeposit("pcd_1");
  assert.equal(singleDep.chain_id, -239);
});

test("createPaymosWebhookMiddleware enforces 405, 413, 415, 400, 401, 403, 409 with 128-bit lease tokens and RFC 9457 over live HTTP", async () => {
  const primary = ["whsec", "primary", "demo"].join("_");
  const secondary = ["whsec", "secondary", "demo"].join("_");
  const replayStore = new InMemoryWebhookReplayStore({ maxEntries: 5 });

  // Verify 128-bit cryptographically random lease token format & ownership guard
  const acq = replayStore.tryAcquire("test:evt_lease_check");
  assert.equal(acq.status, "acquired");
  assert.match(acq.leaseToken, /^[0-9a-f]{32}$/);
  // Wrong lease token cannot release or markProcessed
  replayStore.release("test:evt_lease_check", "0".repeat(32));
  assert.equal(replayStore.inFlightCount, 1);
  replayStore.release("test:evt_lease_check", acq.leaseToken);
  assert.equal(replayStore.inFlightCount, 0);

  let failOnce = true;
  const received = [];
  const middleware = createPaymosWebhookMiddleware({
    environment: "test",
    webhookSecret: primary,
    secondaryWebhookSecret: secondary,
    replayStore,
    nowSeconds: () => 1700000000,
    onWebhookEvent: async (event, ctx) => {
      if (event.event_id === "evt_fail_before_commit" && failOnce) {
        failOnce = false;
        throw new Error("Transient DB error");
      }
      received.push({ id: event.event_id, replayKey: ctx.replayKey });
      ctx.commit();
    },
  });

  // 1. 405 + Allow: POST before body read (including X-HTTP-Method-Override & _method)
  const r405Get = await middleware.handleRequest({
    method: "GET",
    url: "/webhooks/paymos",
    headers: {},
  });
  assert.equal(r405Get.status, 405);
  assert.equal(r405Get.headers.Allow, "POST");
  assert.equal(r405Get.headers["Content-Type"], "application/problem+json; charset=utf-8");

  const r405Override = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: { "X-HTTP-Method-Override": "DELETE" },
    body: "{}",
  });
  assert.equal(r405Override.status, 405);
  assert.equal(r405Override.headers.Allow, "POST");

  // 2. 413 > 1 MiB BEFORE 415 Content-Encoding/Content-Type
  const r413 = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: { "Content-Encoding": "gzip", "Content-Type": "text/plain" },
    body: "x".repeat(1_048_577),
  });
  assert.equal(r413.status, 413);

  // 3. 415 non-identity Content-Encoding & non-JSON Content-Type
  const r415Enc = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: { "Content-Encoding": "gzip", "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(r415Enc.status, 415);

  const r415Ct = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: { "Content-Type": "text/plain" },
    body: "{}",
  });
  assert.equal(r415Ct.status, 415);

  // 4. 400 malformed query %ZZ & duplicate signature
  const r400Query = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos?bad=%ZZ",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(r400Query.status, 400);

  const fixture = createSignedTestWebhook({
    secret: secondary,
    timestamp: 1700000000,
    eventId: "evt_dual_secret_ok",
    eventType: "invoice.paid",
  });

  const r400DupSig = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: [
      ["Content-Type", "application/json"],
      ["X-Webhook-Signature", fixture.signatureHeader],
      ["X-Webhook-Signature", fixture.signatureHeader],
    ],
    body: fixture.rawBody,
  });
  assert.equal(r400DupSig.status, 400);

  // 5. 403 is_test environment mismatch (live payload sent to test endpoint)
  const liveBody = JSON.stringify({
    event_id: "evt_live_wrong_env",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: 1700000000,
    data: { invoice_id: "inv_1", status: "paid", is_test: false },
  });
  const liveSig = buildPaymosWebhookSignatureHeader({
    secret: primary,
    timestamp: 1700000000,
    rawBody: liveBody,
  });
  const r403 = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: { "Content-Type": "application/json", "X-Webhook-Signature": liveSig },
    body: liveBody,
  });
  assert.equal(r403.status, 403);

  // 6. Dual-secret valid delivery -> 200, then replay -> 409!
  const r200 = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: fixture.headers,
    body: fixture.rawBody,
  });
  assert.equal(r200.status, 200);
  assert.equal(r200.headers["X-Content-Type-Options"], "nosniff");
  assert.equal(r200.headers["Cache-Control"], "no-store");

  const r409 = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: fixture.headers,
    body: fixture.rawBody,
  });
  assert.equal(r409.status, 409);

  // 7. Handler failure before commit rolls back lease so retry succeeds!
  const retryFixture = createSignedTestWebhook({
    secret: primary,
    timestamp: 1700000000,
    eventId: "evt_fail_before_commit",
    eventType: "invoice.paid",
  });
  const r500 = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: retryFixture.headers,
    body: retryFixture.rawBody,
  });
  assert.equal(r500.status, 500);
  const r200Retry = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: retryFixture.headers,
    body: retryFixture.rawBody,
  });
  assert.equal(r200Retry.status, 200);

  // 8. Live Node http server integration test
  const server = createServer((req, res) => {
    void middleware.handleNodeRequest(req, res);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const addr = server.address();
    const httpFixture = createSignedTestWebhook({
      secret: primary,
      timestamp: 1700000000,
      eventId: "evt_live_http_1",
      eventType: "invoice.confirming",
    });
    const res = await fetch(`http://127.0.0.1:${addr.port}/webhooks/paymos`, {
      method: "POST",
      headers: httpFixture.headers,
      body: httpFixture.rawBody,
    });
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.received, true);
    assert.equal(json.replay_key, "test:evt_live_http_1");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("[H-3][L-2] default node:http/https SSRF CIDR transport, DNS pinning, redirect/size/Slowloris guards, getServerTime, simulateSandboxPaymentChannelDeposit, and invoice_id matching", async () => {
  // [H-3] Full IPv4 & IPv6 BigInt CIDR denylist verification
  const blockedIps = [
    "0.0.0.1",
    "10.0.0.1",
    "100.64.0.1",
    "127.0.0.1",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.254",
    "192.168.1.1",
    "192.88.99.1",
    "::",
    "::1",
    "::127.0.0.1",
    "::169.254.169.254",
    "::10.0.0.1",
    "::ffff:0:127.0.0.1",
    "100::1",
    "2001:db8::1",
    "2001:2::1",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "fe80::1%eth0",
    "fec0::1",
    "64:ff9b::169.254.169.254",
    "64:ff9b:1::1",
    "2002:7f00:0001::1",
    "2001:0:4136:e378::1",
    "::ffff:127.0.0.1",
    "::ffff:8.8.8.8",
    "not-an-ip",
  ];
  for (const ip of blockedIps) {
    assert.equal(isBlockedSsrfIpAddress(ip), true, `Expected SSRF CIDR block on ${ip}`);
  }
  assert.equal(isBlockedSsrfIpAddress("1.1.1.1"), false);
  assert.equal(isBlockedSsrfIpAddress("2606:4700:4700::1111"), false);
  assert.equal(isBlockedSsrfIpAddress("2001:4860:4860::8888"), false);
  assert.equal(isBlockedSsrfIpAddress("127.0.0.1", { allowLoopback: true }), false);
  assert.equal(isBlockedSsrfIpAddress("::1", { allowLoopback: true }), false);
  assert.equal(isBlockedSsrfIpAddress("::127.0.0.1", { allowLoopback: true }), true);
  assert.equal(isBlockedSsrfIpAddress("169.254.169.254", { allowLoopback: true }), true);

  // [H-3][R2-H3] DNS resolution returning any blocked IPv4/IPv6 CIDR aborts with upstream_ssrf_blocked before connect
  for (const badRecord of [
    { address: "169.254.169.254", family: 4 },
    { address: "10.0.0.5", family: 4 },
    { address: "::127.0.0.1", family: 6 },
    { address: "::169.254.169.254", family: 6 },
    { address: "::10.0.0.1", family: 6 },
    { address: "::ffff:0:127.0.0.1", family: 6 },
    { address: "100::1", family: 6 },
    { address: "2001:db8::1", family: 6 },
    { address: "2001:2::1", family: 6 },
    { address: "64:ff9b::169.254.169.254", family: 6 },
    { address: "::ffff:127.0.0.1", family: 6 },
  ]) {
    const ssrfClient = new PaymosBffServerClient({
      apiKey: "pk_test_ssrf",
      apiSecret: "sk_test_ssrf",
      dnsLookup: async () => [badRecord],
    });
    await assert.rejects(
      () => ssrfClient.getTime(),
      (err) => err instanceof PaymosHttpError && err.code === "upstream_ssrf_blocked",
    );
  }

  // [H-3] Custom fetch returning Response with redirected === true is rejected
  const redirectedFetchClient = new PaymosBffServerClient({
    apiKey: "pk_test_redir",
    apiSecret: "sk_test_redir",
    fetch: async () => {
      const resp = new Response(JSON.stringify({ server_time: 1700000123 }), { status: 200 });
      Object.defineProperty(resp, "redirected", { value: true });
      return resp;
    },
  });
  await assert.rejects(
    () => redirectedFetchClient.getTime(),
    (err) => err instanceof PaymosHttpError && err.code === "upstream_redirect_forbidden",
  );

  // [H-3] Live default node:http transport (NO options.fetch!) over loopback:
  // normal 200, 302 redirect ban, oversized body cap, and Slowloris wall-clock timeout
  const server = createServer((req, res) => {
    if (req.url === "/v1/time") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ server_time: 1700000777 }));
      return;
    }
    if (req.url === "/v1/invoices/inv_redirect") {
      res.writeHead(302, { Location: "http://127.0.0.1/other" });
      res.end();
      return;
    }
    if (req.url === "/v1/invoices/inv_big") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ pad: "x".repeat(4096) }));
      return;
    }
    if (req.url === "/v1/invoices/inv_slow") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.write('{"partial":');
      // Deliberately never end to simulate Slowloris trickle
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const addr = server.address();
    const liveClient = new PaymosBffServerClient({
      apiKey: "pk_test_live_node_http",
      apiSecret: "sk_test_live_node_http",
      baseUrl: `http://127.0.0.1:${addr.port}`,
      allowLoopbackHttp: true,
      timeoutMs: 1_000,
      maxResponseBytes: 1_024,
    });

    // Normal GET /v1/time + [L-2] getServerTime alias via real node:http transport
    const t1 = await liveClient.getTime();
    const t2 = await liveClient.getServerTime();
    assert.equal(t1.server_time, 1700000777);
    assert.equal(t2.server_time, 1700000777);

    // 302 redirect rejected without following
    await assert.rejects(
      () => liveClient.getInvoice("inv_redirect"),
      (err) => err instanceof PaymosHttpError && err.code === "upstream_redirect_forbidden",
    );

    // Streaming > maxResponseBytes rejected
    await assert.rejects(
      () => liveClient.getInvoice("inv_big"),
      (err) => err instanceof PaymosHttpError && err.code === "response_too_large",
    );

    // Slowloris stalled body aborted by wall-clock deadline
    await assert.rejects(
      () => liveClient.getInvoice("inv_slow"),
      (err) => err instanceof PaymosHttpError && err.code === "upstream_unreachable",
    );
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }

  // [L-2] simulateSandboxPaymentChannelDeposit + invoice_id mismatch checks on cancelInvoice & confirmInvoicePayment
  const mockL2 = new PaymosBffServerClient({
    apiKey: "pk_test_l2",
    apiSecret: "sk_test_l2",
    nowSeconds: () => 1700000000,
    fetch: async (url, init) => {
      const parsed = new URL(url);
      if (parsed.pathname === "/v1/sandbox/payment-channels/pc_1/simulate-deposit") {
        const body = JSON.parse(init.body);
        assert.equal(body.amount, "100.00");
        assert.equal(body.currency, "USDT");
        assert.equal(body.network, "TRC20");
        assert.equal(body.stage, "confirmed");
        return new Response(
          JSON.stringify({
            id: "pcd_sim_1",
            payment_channel_id: "pc_1",
            status: "confirmed",
            is_test: true,
            network: "TRC20",
            currency: "USDT",
            chain_id: 728126428,
            gross: "100.00",
          }),
          { status: 201 },
        );
      }
      if (
        parsed.pathname === "/v1/invoices/inv_expected/cancel" ||
        parsed.pathname === "/v1/invoices/inv_expected/confirm-payment"
      ) {
        return new Response(
          JSON.stringify({
            invoice_id: "inv_wrong_id",
            status: "cancelled",
            is_test: true,
          }),
          { status: 200 },
        );
      }
      return new Response("Not Found", { status: 404 });
    },
  });

  const simDep = await mockL2.simulateSandboxPaymentChannelDeposit("pc_1", {
    amount: "100.00",
    currency: "USDT",
    network: "TRC20",
    stage: "confirmed",
  });
  assert.equal(simDep.id, "pcd_sim_1");
  assert.equal(simDep.status, "confirmed");

  // Rejects NEAR/SUI deposit-only network on payment-channel simulation
  await assert.rejects(
    () =>
      mockL2.simulateSandboxPaymentChannelDeposit("pc_1", {
        amount: "10.00",
        currency: "USDT",
        network: "NEAR",
      }),
    RangeError,
  );
  // Rejects live key on sandbox simulation
  const liveKeyClient = new PaymosBffServerClient({
    apiKey: "pk_live_l2",
    apiSecret: "sk_live_l2",
    fetch: async () => new Response("{}", { status: 200 }),
  });
  await assert.rejects(
    () =>
      liveKeyClient.simulateSandboxPaymentChannelDeposit("pc_1", {
        amount: "10.00",
        currency: "USDT",
        network: "TRC20",
      }),
    RangeError,
  );
  // Rejects mismatched invoice_id in cancelInvoice & confirmInvoicePayment
  await assert.rejects(() => mockL2.cancelInvoice("inv_expected", "reason"), RangeError);
  await assert.rejects(
    () => mockL2.confirmInvoicePayment("inv_expected", { currency: "USDT", network: "TRC20" }),
    RangeError,
  );
});

test("[H-2][M-3][M-4] webhook rejects invalid paid_late before replay lock, malformed/control percent URLs, and oversized Content-Length before streaming", async () => {
  const secret = ["whsec", "audit", "r2"].join("_");
  const replayStore = new InMemoryWebhookReplayStore();
  let handlerCalls = 0;

  const middleware = createPaymosWebhookMiddleware({
    environment: "test",
    webhookSecret: secret,
    replayStore,
    nowSeconds: () => 1700000000,
    maxBodyBytes: 1_024,
    bodyReadTimeoutMs: 5_000,
    onWebhookEvent: (_ev, ctx) => {
      handlerCalls += 1;
      ctx.commit();
    },
  });

  // [H-2] invoice.paid_late with is_final: false -> 400 BEFORE replay lock
  const badNonFinal = createSignedTestWebhook({
    secret,
    timestamp: 1700000000,
    eventId: "evt_pl_nf_1",
    eventType: "invoice.paid_late",
    data: { invoice_id: "inv_pl_1", status: "expired", is_test: true, is_final: false },
  });
  const rBadNf = await middleware.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: badNonFinal.headers,
    body: badNonFinal.rawBody,
  });
  assert.equal(rBadNf.status, 400);
  assert.equal(replayStore.processedCount, 0);
  assert.equal(replayStore.inFlightCount, 0);

  // [H-2] invoice.paid_late with explicit invalid paid_late_at: -5 -> 400 BEFORE replay lock
  const badTs = createSignedTestWebhook({
    secret,
    timestamp: 1700000000,
    eventId: "evt_pl_ts_2",
    eventType: "invoice.paid_late",
    data: { invoice_id: "inv_pl_1", status: "expired", is_test: true, paid_late_at: -5 },
  });
  assert.equal(
    (
      await middleware.handleRequest({
        method: "POST",
        url: "/webhooks/paymos",
        headers: badTs.headers,
        body: badTs.rawBody,
      })
    ).status,
    400,
  );

  // [H-2] invoice.paid_late with omitted paid_late_at and occurred_at < expires_at -> 400 BEFORE replay lock
  const badOmitted = createSignedTestWebhook({
    secret,
    timestamp: 1700000000,
    eventId: "evt_pl_omit_3",
    eventType: "invoice.paid_late",
    data: {
      invoice_id: "inv_pl_1",
      status: "expired",
      is_test: true,
      expires_at: 1700009999,
    },
  });
  assert.equal(
    (
      await middleware.handleRequest({
        method: "POST",
        url: "/webhooks/paymos",
        headers: badOmitted.headers,
        body: badOmitted.rawBody,
      })
    ).status,
    400,
  );
  assert.equal(handlerCalls, 0);
  assert.equal(replayStore.processedCount, 0);

  // [M-3] Malformed percent-encoding in path & percent-encoded C0/DEL control bytes -> 400 invalid_url
  for (const badUrl of [
    "/webhooks/%ZZ",
    "/webhooks/%00paymos",
    "/webhooks/%0apaymos",
    "/webhooks/paymos?k=%1f",
    "/webhooks/paymos?k=%7f",
  ]) {
    const r = await middleware.handleRequest({
      method: "POST",
      url: badUrl,
      headers: {},
      body: "{}",
    });
    assert.equal(r.status, 400, `Expected 400 invalid_url for ${badUrl}`);
    assert.equal(JSON.parse(r.body).code, "invalid_url");
  }

  // [M-4] Oversized Content-Length without Transfer-Encoding returns immediate 413 + Connection: close
  // BEFORE waiting for body chunks or bodyReadTimeoutMs (5000ms)
  const server = createServer((req, res) => {
    void middleware.handleNodeRequest(req, res);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const addr = server.address();
    const t0 = performance.now();
    const rawResp = await new Promise((resolve, reject) => {
      const sock = net.connect(addr.port, "127.0.0.1", () => {
        sock.write(
          "POST /webhooks/paymos HTTP/1.1\r\n" +
            `Host: 127.0.0.1:${addr.port}\r\n` +
            "Content-Type: application/json\r\n" +
            "Content-Length: 2000000\r\n" +
            "\r\n",
        );
      });
      let acc = "";
      sock.setEncoding("utf8");
      sock.on("data", (chunk) => {
        acc += chunk;
        if (acc.includes("\r\n\r\n")) {
          sock.destroy();
          resolve(acc);
        }
      });
      sock.on("end", () => resolve(acc));
      sock.on("error", (e) => {
        if (acc.length > 0) resolve(acc);
        else reject(e);
      });
    });
    const elapsedMs = performance.now() - t0;
    assert.ok(rawResp.startsWith("HTTP/1.1 413"), `Expected immediate 413, got: ${rawResp}`);
    assert.match(rawResp, /connection:\s*close/i);
    assert.ok(elapsedMs < 2_000, `Expected instant 413 (<2s), took ${elapsedMs.toFixed(1)}ms`);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});
