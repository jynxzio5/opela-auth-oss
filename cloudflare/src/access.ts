/**
 * Central authorization policy for /api/admin/* and /api/developer/*.
 *
 * Every authenticated request passes through `checkRoutePolicy` (role rules) and, when the
 * path names a product, key, user or blacklist entry, through an ownership check on the
 * resource returned by `resourceForPath`. Anything not explicitly allowed is denied.
 */
import { isSuperAdmin, type AuthContext } from "./security.js";

export type AccessDecision = { ok: true } | { ok: false; status: number; error: string };

const ALLOW: AccessDecision = { ok: true };
const deny = (error: string, status = 403): AccessDecision => ({ ok: false, status, error });

/** Available to every signed-in account, whatever its role. */
const SELF_ROUTES = new Set([
  "GET /api/admin/me",
  "POST /api/admin/change-password",
  "POST /api/developer/change-password",
]);

/** Everything a reseller may do beyond SELF_ROUTES. */
const RESELLER_ROUTES = new Set([
  "GET /api/admin/products",
  "GET /api/admin/keys",
  "POST /api/admin/keys",
  "POST /api/admin/keys/generate",
]);

/** Platform-wide operations. */
const SUPER_ADMIN_ROUTES = new Set([
  "GET /api/admin/loader/update",
  "PUT /api/admin/loader/update",
  "POST /api/admin/settings",
  "POST /api/admin/users",
  "POST /api/admin/keys/reset-all",
]);

const TENANT_ROLES = new Set(["Developer", "Seller"]);

export function checkRoutePolicy(auth: AuthContext, method: string, path: string): AccessDecision {
  if (!auth.isAuthed) return deny("Unauthorized access", 401);
  if (isSuperAdmin(auth)) return ALLOW;

  const route = `${method.toUpperCase()} ${path}`;
  if (SELF_ROUTES.has(route)) return ALLOW;
  if (SUPER_ADMIN_ROUTES.has(route) || /^\/api\/admin\/users\/[^/]+\/reset-password$/.test(path)) {
    return deny("Super Admin required.");
  }

  // Without a tenant, list queries would be unscoped and return every tenant's rows.
  if (!auth.ownerId) return deny("Tenant scope required.");

  if (auth.role === "Reseller") {
    return RESELLER_ROUTES.has(route) ? ALLOW : deny("Resellers cannot access this resource.");
  }
  return TENANT_ROLES.has(auth.role) ? ALLOW : deny("Insufficient role for this resource.");
}

export type ResourceRef = { kind: "product" | "key" | "user" | "blacklist"; id: string };

/** Collection-level actions that share a prefix with /keys/:key. */
const KEY_COLLECTION_ACTIONS = new Set(["generate", "bulk", "reset-all"]);

/** The single resource a path addresses, or null for collection routes. */
export function resourceForPath(path: string): ResourceRef | null {
  const m = path.match(/^\/api\/admin\/(products|keys|users|blacklists)\/([^/]+)(?:\/.*)?$/);
  if (!m) return null;
  const id = decodeURIComponent(m[2]).trim();
  switch (m[1]) {
    case "products":
      return { kind: "product", id };
    case "keys":
      return KEY_COLLECTION_ACTIONS.has(id) ? null : { kind: "key", id };
    case "users":
      return { kind: "user", id };
    default:
      return { kind: "blacklist", id };
  }
}

const LICENSE_KEY_PATTERN = /^[A-Z0-9_-]{4,128}$/;

/** Same character set the client License RPC accepts. */
export function isValidLicenseKey(key: string): boolean {
  return LICENSE_KEY_PATTERN.test(key);
}
