import assert from "node:assert/strict";
import { test } from "node:test";
import { checkRoutePolicy, isValidLicenseKey, resourceForPath } from "./access.js";
import type { AuthContext } from "./security.js";

const admin: AuthContext = { isAuthed: true, username: "Admin", role: "Super Admin", ownerId: null };
const dev: AuthContext = { isAuthed: true, username: "dev", role: "Developer", ownerId: "own_a" };
const reseller: AuthContext = { isAuthed: true, username: "res", role: "Reseller", ownerId: "own_a" };

const status = (auth: AuthContext, method: string, path: string) => {
  const d = checkRoutePolicy(auth, method, path);
  return d.ok ? 200 : d.status;
};

test("platform operations require Super Admin", () => {
  const routes: Array<[string, string]> = [
    ["PUT", "/api/admin/loader/update"],
    ["POST", "/api/admin/settings"],
    ["POST", "/api/admin/users"],
    ["POST", "/api/admin/users/someone/reset-password"],
    ["POST", "/api/admin/keys/reset-all"],
  ];
  for (const [method, path] of routes) {
    assert.equal(status(admin, method, path), 200, `${method} ${path}`);
    assert.equal(status(dev, method, path), 403, `${method} ${path}`);
    assert.equal(status(reseller, method, path), 403, `${method} ${path}`);
  }
});

test("developers keep their own tenant routes", () => {
  assert.equal(status(dev, "GET", "/api/admin/products"), 200);
  assert.equal(status(dev, "POST", "/api/admin/resellers"), 200);
  assert.equal(status(dev, "POST", "/api/admin/keys/generate"), 200);
});

test("resellers are limited to selling keys", () => {
  assert.equal(status(reseller, "POST", "/api/admin/keys/generate"), 200);
  assert.equal(status(reseller, "GET", "/api/admin/keys"), 200);
  assert.equal(status(reseller, "POST", "/api/admin/resellers"), 403);
  assert.equal(status(reseller, "POST", "/api/admin/resellers/r1/credits"), 403);
  assert.equal(status(reseller, "POST", "/api/admin/products"), 403);
});

test("accounts without a tenant or known role are denied", () => {
  assert.equal(status({ ...dev, ownerId: null }, "GET", "/api/admin/products"), 403);
  assert.equal(status({ ...dev, role: "User" }, "GET", "/api/admin/products"), 403);
  assert.equal(status({ ...dev, isAuthed: false }, "GET", "/api/admin/me"), 401);
  assert.equal(status({ ...dev, ownerId: null }, "GET", "/api/admin/me"), 200);
});

test("resourceForPath finds the addressed resource", () => {
  assert.deepEqual(resourceForPath("/api/admin/products/p1/versions/1.0/rollback"), { kind: "product", id: "p1" });
  assert.deepEqual(resourceForPath("/api/admin/keys/ABC-1/revoke"), { kind: "key", id: "ABC-1" });
  assert.deepEqual(resourceForPath("/api/admin/users/a%20b"), { kind: "user", id: "a b" });
  assert.deepEqual(resourceForPath("/api/admin/blacklists/b1"), { kind: "blacklist", id: "b1" });
  assert.equal(resourceForPath("/api/admin/keys/generate"), null);
  assert.equal(resourceForPath("/api/admin/products"), null);
});

test("license key format", () => {
  assert.equal(isValidLicenseKey("OPELA-APP-1234"), true);
  assert.equal(isValidLicenseKey("AB"), false);
  assert.equal(isValidLicenseKey("KEY<B>"), false);
});
