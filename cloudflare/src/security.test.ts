import assert from "node:assert/strict";
import { test } from "node:test";
import {
  assertProductAccess,
  hashPassword,
  isAllowedWebhookUrl,
  isSuperAdmin,
  verifyPassword,
  type AuthContext,
} from "./security.js";

test("pbkdf2 hash verifies and upgrades from legacy sha256", async () => {
  const modern = await hashPassword("correct-horse");
  assert.match(modern, /^pbkdf2\$100000\$/);
  const ok = await verifyPassword("correct-horse", modern);
  assert.equal(ok.ok, true);
  assert.equal(ok.needsRehash, false);

  const enc = new TextEncoder().encode("legacy-pass");
  const buf = await crypto.subtle.digest("SHA-256", enc);
  const legacy = Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
  const legacyCheck = await verifyPassword("legacy-pass", legacy);
  assert.equal(legacyCheck.ok, true);
  assert.equal(legacyCheck.needsRehash, true);
});

test("tenant product access", () => {
  const tenant: AuthContext = { isAuthed: true, username: "dev", role: "Developer", ownerId: "own_a" };
  const admin: AuthContext = { isAuthed: true, username: "Admin", role: "Super Admin", ownerId: null };
  assert.equal(isSuperAdmin(admin), true);
  assert.doesNotThrow(() => assertProductAccess(tenant, { id: "p1", ownerId: "own_a" }));
  assert.throws(() => assertProductAccess(tenant, { id: "p2", ownerId: "own_b" }));
  assert.doesNotThrow(() => assertProductAccess(admin, { id: "p2", ownerId: "own_b" }));
});

test("webhook allowlist blocks SSRF targets", () => {
  assert.equal(isAllowedWebhookUrl("https://discord.com/api/webhooks/1/abc"), true);
  assert.equal(isAllowedWebhookUrl("https://discordapp.com/api/webhooks/1/abc"), true);
  assert.equal(isAllowedWebhookUrl("http://discord.com/api/webhooks/1/abc"), false);
  assert.equal(isAllowedWebhookUrl("https://evil.example/hook"), false);
  assert.equal(isAllowedWebhookUrl("https://127.0.0.1/hook"), false);
  assert.equal(isAllowedWebhookUrl("https://169.254.169.254/latest/meta-data"), false);
});
