import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { after, before, test } from "node:test";
import { getPlatformProxy } from "wrangler";
import worker, { dispatchRpc, type Env } from "./worker.js";

/** Runs the real router against an in-memory D1/KV. Nothing is persisted or sent to Cloudflare. */
let env: Env;
let dispose: () => Promise<void>;
const pending: Promise<unknown>[] = [];
const ctx = { waitUntil: (p: Promise<unknown>) => { pending.push(p); }, passThroughOnException() {} } as any;

async function call(method: string, path: string, token = "", body?: unknown, ip = "192.0.2.1") {
  const res = await worker.fetch(new Request(`https://auth.example.com${path}`, {
    method,
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": ip,
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  }) as any, env, ctx);
  return { status: res.status, body: await res.json() as any };
}

async function register(username: string) {
  const r = await call("POST", "/api/developer/register", "", { username, password: "password-1" });
  assert.equal(r.status, 200);
  return r.body as { token: string; ownerId: string };
}

function client() {
  let token: string | null = null;
  let ref: string | null = null;
  const session = {
    get sessionToken() { return token; },
    get sessionUserRef() { return ref; },
    setSession(t: string, r: string) { token = t; ref = r; },
    clearSession() { token = null; ref = null; },
  };
  return (method: string, args: Record<string, unknown>) => dispatchRpc(method, args, env, session, "192.0.2.9") as Promise<any>;
}

let admin = "";
let a: { token: string; ownerId: string };
let b: { token: string; ownerId: string };

before(async () => {
  const proxy = await getPlatformProxy<any>({ configPath: "wrangler.example.toml", persist: false, remoteBindings: false });
  dispose = proxy.dispose;
  env = { ...proxy.env, ADMIN_PASSWORD: "test-admin-password", ADMIN_TOKEN: "test-admin-token" };
  for (const file of readdirSync("migrations").sort()) {
    const sql = readFileSync(`migrations/${file}`, "utf8").replace(/--.*$/gm, "");
    for (const stmt of sql.split(";").map((s) => s.trim()).filter(Boolean)) await env.DB.prepare(stmt).run();
  }
  await env.DB.prepare("INSERT INTO platform_settings VALUES ('system_settings', ?, '')")
    .bind(JSON.stringify({ rateLimitPerMinute: 5000, webhookUrl: "https://discord.com/api/webhooks/1/platform" })).run();
  admin = (await call("POST", "/api/admin/login", "", { username: "Admin", password: "test-admin-password" })).body.token;
  a = await register("dev_a");
  b = await register("dev_b");
  assert.equal((await call("POST", "/api/admin/products", a.token, { id: "prod-a", slug: "prod-a", name: "A" })).status, 200);
  assert.equal((await call("POST", "/api/admin/products", b.token, { id: "prod-b", slug: "prod-b", name: "B" })).status, 200);
});

after(async () => {
  await Promise.allSettled(pending);
  await dispose();
});

async function makeKey(token: string, key: string, extra: Record<string, unknown> = {}) {
  const r = await call("POST", "/api/admin/keys", token, { key, productId: "prod-a", keyType: "30Days", ...extra });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return r.body;
}

test("tenants cannot reach each other's products or keys", async () => {
  await makeKey(a.token, "ISO-KEY-1");
  for (const [method, path] of [
    ["POST", "/api/admin/products/prod-a/pause"],
    ["GET", "/api/admin/products/prod-a/runtime"],
    ["POST", "/api/admin/products/prod-a/versions"],
    ["POST", "/api/admin/keys/ISO-KEY-1/revoke"],
    ["POST", "/api/admin/keys/ISO-KEY-1/extend"],
    ["DELETE", "/api/admin/keys/ISO-KEY-1"],
    ["DELETE", "/api/admin/users/ISO-KEY-1"],
    ["GET", "/api/admin/users/dev_a/detail"],
  ]) {
    assert.equal((await call(method, path, b.token, method === "POST" ? {} : undefined)).status, 404, `${method} ${path}`);
  }
  assert.equal((await call("POST", "/api/admin/keys/ISO-KEY-1/revoke", a.token)).body.status, "revoked");
  const paused = await call("POST", "/api/admin/products/prod-b/pause", b.token);
  assert.deepEqual(paused.body.map((p: any) => p.id), ["prod-b"]);
  await call("POST", "/api/admin/products/prod-b/pause", b.token);
});

test("platform routes are Super Admin only", async () => {
  assert.equal((await call("POST", "/api/admin/users", a.token, { username: "x", password: "password-1" })).status, 403);
  assert.equal((await call("PUT", "/api/admin/loader/update", a.token, {})).status, 403);
  assert.equal((await call("GET", "/api/admin/settings", a.token)).body.webhookUrl, null);
  assert.ok((await call("GET", "/api/admin/settings", admin)).body.webhookUrl);
});

test("existing keys are not overwritten and universal keys are refused", async () => {
  await makeKey(a.token, "DUP-KEY-1");
  assert.equal((await call("POST", "/api/admin/keys", b.token, { key: "DUP-KEY-1", productId: "prod-b" })).status, 409);
  assert.equal((await call("POST", "/api/admin/keys", b.token, { productId: "*" })).status, 403);
});

test("client sessions do not open the panel", async () => {
  await makeKey(a.token, "DEV_B");
  const rpc = client();
  const login = await rpc("License", { key: "DEV_B", ownerId: a.ownerId, appId: "prod-a", hwid: "h", deviceId: "d" });
  assert.equal((await call("GET", "/api/admin/me", login.sessionToken)).status, 401);
});

test("sessions expire, and a password change ends the others", async () => {
  const dev = await register("dev_sessions");
  const second = (await call("POST", "/api/admin/login", "", { username: "dev_sessions", password: "password-1" })).body.token;
  assert.equal((await call("GET", "/api/admin/me", second)).status, 200);
  const changed = await call("POST", "/api/admin/change-password", dev.token, { oldPassword: "password-1", newPassword: "password-2" });
  assert.equal(changed.status, 200);
  assert.equal((await call("GET", "/api/admin/me", second)).status, 401);
  assert.equal((await call("GET", "/api/admin/me", dev.token)).status, 200);

  await env.DB.prepare("UPDATE sessions SET dataJson = json_set(dataJson, '$.sessionExpiresAt', '2020-01-01T00:00:00Z') WHERE token = ?")
    .bind(dev.token).run();
  assert.equal((await call("GET", "/api/admin/me", dev.token)).status, 401);
});

test("wrong passwords for a real account trigger the lockout", async () => {
  await register("dev_lockout");
  const attempt = (password: string) =>
    call("POST", "/api/admin/login", "", { username: "dev_lockout", password }, "192.0.2.77");
  for (let i = 0; i < 5; i++) assert.equal((await attempt("nope-nope")).status, 401);
  assert.equal((await attempt("password-1")).status, 429);
});

test("resellers spend credits on their developer's products only", async () => {
  const made = await call("POST", "/api/admin/resellers", a.token, { username: "shop", password: "password-1", balanceCredits: 3 });
  assert.equal(made.status, 200);
  const shop = (await call("POST", "/api/admin/login", "", { username: "shop", password: "password-1" })).body.token;
  assert.equal((await call("POST", `/api/admin/resellers/${made.body.id}/credits`, shop, { amount: 50 })).status, 403);
  assert.equal((await call("POST", "/api/admin/keys/generate", shop, { productId: "prod-b", count: 1 })).status, 404);
  const batches = await Promise.all([2, 2].map((count) =>
    call("POST", "/api/admin/keys/generate", shop, { productId: "prod-a", count })));
  assert.deepEqual(batches.map((r) => r.status).sort(), [200, 402]);
  const row = await env.DB.prepare("SELECT balanceCredits FROM resellers WHERE id = ?").bind(made.body.id).first<any>();
  assert.equal(row.balanceCredits, 1);
});

test("multi-device keys keep working after a second device", async () => {
  await makeKey(a.token, "MULTI-1", { maxDevices: 2 });
  const base = { ownerId: a.ownerId, appId: "prod-a", key: "MULTI-1" };
  const [one, two] = [client(), client()];
  await one("License", { ...base, hwid: "h1", deviceId: "d1" });
  await two("License", { ...base, hwid: "h2", deviceId: "d2" });
  assert.equal((await one("Heartbeat", { hwid: "h1", deviceId: "d1" })).ok, true);
  assert.equal((await two("Heartbeat", { hwid: "h2", deviceId: "d2" })).ok, true);
  await assert.rejects(client()("License", { ...base, hwid: "h3", deviceId: "d3" }), /DEVICE_LIMIT/);
});

test("lifetime keys stay lifetime and custom durations are honoured", async () => {
  await makeKey(a.token, "LIFE-1", { keyType: "Lifetime" });
  assert.equal((await call("POST", "/api/admin/keys/LIFE-1/extend", a.token, { hours: 1 })).status, 400);
  await client()("License", { ownerId: a.ownerId, appId: "prod-a", key: "LIFE-1", hwid: "h", deviceId: "d" });
  assert.equal((await call("POST", "/api/admin/keys/LIFE-1/extend", a.token, { hours: 1 })).status, 400);
  assert.equal((await makeKey(a.token, "CUST-1", { keyType: "Custom", customHours: 5 })).durationHours, 5);
});

test("compensation and unpausing add time to active keys", async () => {
  await makeKey(a.token, "TIME-1");
  await client()("License", { ownerId: a.ownerId, appId: "prod-a", key: "TIME-1", hwid: "h", deviceId: "d" });
  const expiry = async () => Date.parse((await env.DB.prepare("SELECT expiresAt FROM license_keys WHERE key = 'TIME-1'").first<any>()).expiresAt);
  const start = await expiry();
  await call("POST", "/api/admin/subscriptions/compensate", a.token, { targetProductId: "*", addHours: 2 });
  assert.equal(await expiry() - start, 2 * 3600_000);

  await call("POST", "/api/admin/products/prod-a/pause", a.token);
  await env.DB.prepare("UPDATE products SET pausedAt = ? WHERE id = 'prod-a'").bind(new Date(Date.now() - 3600_000).toISOString()).run();
  await call("POST", "/api/admin/products/prod-a/pause", a.token);
  assert.ok(await expiry() - start >= 3 * 3600_000);
});

test("a tenant freeze covers only that tenant", async () => {
  assert.equal((await call("POST", "/api/admin/subscriptions/freeze", b.token, { action: "freeze" })).body.freezeState.isFrozen, true);
  const { results } = await env.DB.prepare("SELECT id, isPaused FROM products ORDER BY id").all<any>();
  assert.deepEqual(results.map((r) => [r.id, r.isPaused]), [["prod-a", 0], ["prod-b", 1]]);
  assert.equal((await call("GET", "/api/admin/subscriptions/freeze-status", a.token)).body.isFrozen, false);
  assert.equal((await call("POST", "/api/admin/subscriptions/freeze", b.token, { action: "unfreeze" })).body.freezeState.isFrozen, false);
});

test("API keys stop working when their developer is suspended", async () => {
  const dev = await register("dev_api");
  const key = (await call("POST", "/api/admin/apikeys", dev.token, { name: "ci" })).body.apiKey.key;
  assert.equal((await call("GET", "/api/admin/products", key)).status, 200);
  await env.DB.prepare("UPDATE sellers SET status = 'suspended' WHERE username = 'dev_api'").run();
  assert.equal((await call("GET", "/api/admin/products", key)).status, 401);
});

test("signing in to one account does not reset failures against another", async () => {
  await register("dev_reset");
  const attempt = (username: string, password: string) =>
    call("POST", "/api/admin/login", "", { username, password }, "192.0.2.78");
  for (let i = 0; i < 4; i++) await attempt("Admin", "wrong-guess");
  assert.equal((await attempt("dev_reset", "password-1")).status, 200);
  await attempt("Admin", "wrong-guess");
  assert.equal((await attempt("Admin", "wrong-guess")).status, 429);
});

test("a manifest checksum allowlist is enforced on heartbeat", async () => {
  await makeKey(a.token, "SUM-KEY-1");
  await env.DB.prepare("INSERT INTO platform_settings (key, value, updatedAt) VALUES ('manifest:prod-a', ?, '')")
    .bind(JSON.stringify({ productId: "prod-a", allowedChecksums: ["abc123"] })).run();
  const rpc = client();
  await rpc("License", { ownerId: a.ownerId, appId: "prod-a", key: "SUM-KEY-1", hwid: "h", deviceId: "d" });
  assert.equal((await rpc("Heartbeat", { hwid: "h", deviceId: "d", checksumHex: "ABC123" })).ok, true);
  await assert.rejects(rpc("Heartbeat", { hwid: "h", deviceId: "d", checksumHex: "ffff" }), /integrity/);
});

test("uploads that cannot fit in a D1 row are refused, and smaller ones round-trip", async () => {
  await call("POST", "/api/admin/products", a.token, {
    id: "prod-files", slug: "prod-files", name: "Files", features: { customFiles: true },
  });
  const upload = (size: number) => call("POST", "/api/admin/products/prod-files/files", a.token, {
    fileName: "app.zip", fileType: "Executable", dataBase64: Buffer.alloc(size, 7).toString("base64"),
  });
  assert.equal((await upload(1_400_001)).status, 413);
  const ok = await upload(1_400_000);
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  const list = await call("GET", "/api/admin/products/prod-files/files", a.token);
  assert.equal(list.body[0].sizeBytes, 1_400_000);
});

test("SDK samples never fake a successful license check", async () => {
  const { snippets } = (await call("GET", "/api/admin/sdk", a.token)).body;
  assert.match(snippets.cpp, /AuthenticateKey/);
  for (const lang of ["csharp", "python", "rust"]) assert.match(snippets[lang], /no official/);
});

test("the weekly chart counts every event, not only the latest ones", async () => {
  const dev = await register("dev_chart");
  assert.equal((await call("POST", "/api/admin/products", dev.token, { id: "prod-chart", slug: "prod-chart", name: "Chart" })).status, 200);
  const at = (daysAgo: number) => new Date(Date.now() - daysAgo * 86400_000).toISOString();
  const insert = env.DB.prepare("INSERT INTO activity_logs (id, type, productId, status, timestamp) VALUES (?, ?, ?, 'success', ?)");
  const rows = [
    ...Array.from({ length: 70 }, (_, i) => insert.bind(`chart-now-${i}`, "login", "prod-chart", at(0))),
    ...Array.from({ length: 5 }, (_, i) => insert.bind(`chart-old-${i}`, "key_activated", "prod-chart", at(4))),
    insert.bind("chart-expired", "login", "prod-chart", at(9)),
    insert.bind("chart-other", "file_download", "prod-b", at(4)),
  ];
  await env.DB.batch(rows);
  const { chartData } = (await call("GET", "/api/admin/stats", dev.token)).body;
  assert.equal(chartData.length, 7);
  assert.equal(chartData[6].logins, 70);
  assert.equal(chartData[2].activations, 5);
  assert.equal(chartData.reduce((n: number, d: any) => n + d.downloads, 0), 0);
  assert.equal(chartData.reduce((n: number, d: any) => n + d.logins, 0), 70);
});
