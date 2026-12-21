/**
 * OpelaAuth Developer Licensing & Session Gateway (Cloudflare Worker).
 *
 * Hosts:
 * - auth.example.com — panel SPA + admin APIs + ONP WebSocket gateway
 * - workers.dev — full surface for development and testing
 */

import {
  OnpServerSession,
  LogicalOpcode,
} from "./onp.js";
import {
  AuthContext,
  HttpError,
  assertProductAccess,
  canAccessOwner,
  corsHeaders as securityCorsHeaders,
  enforceHttpRateLimit,
  fileExtensionAllowed,
  hashPassword,
  isAllowedWebhookUrl,
  isSuperAdmin,
  safeClientError,
  verifyPassword,
} from "./security.js";
import { checkRoutePolicy, isValidLicenseKey, resourceForPath } from "./access.js";
import { log, logRequest, newRequestId } from "./log.js";
import {
  CatalogProduct,
  DEFAULT_PRODUCT_FEATURES,
  type ProductFeatures,
} from "./types.js";
import {
  deleteProduct as dbDeleteProduct,
  getProducts as dbGetProducts,
  isSteamWatchEnabled,
  normalizeProduct as dbNormalizeProduct,
  saveProducts as dbSaveProducts,
  toPublicProduct as dbToPublicProduct,
} from "./db/products.js";
import {
  assertResellerKeyQuota,
  refundResellerCredits,
  reserveResellerCredits,
  deleteResellerRecord as dbDeleteResellerRecord,
  getResellers as dbGetResellers,
  mapResellerBodyFields,
  saveResellerRecord as dbSaveResellerRecord,
  type ResellerRecord,
} from "./db/resellers.js";
import {
  dispatchWebhook as dbDispatchWebhook,
  getWebhooks as dbGetWebhooks,
  saveWebhooks as dbSaveWebhooks,
  type WebhookEndpointRecord,
  type WebhookDispatchPayload,
} from "./db/webhooks.js";
import { checkSteamUpdateForProduct as steamCheckUpdate } from "./steam/watcher.js";
// logActivity cast at call site — Steam watcher deps stay loosely typed

export type { CatalogProduct, ProductFeatures, ResellerRecord, WebhookEndpointRecord };

export interface Env {
  ASSETS: { fetch: (request: Request) => Promise<Response> };
  CATALOG_KV: KVNamespace;
  USERS_KV: KVNamespace;
  SESSIONS_KV: KVNamespace;
  MANIFESTS_KV: KVNamespace;
  /** Required in production — catalog/keys/users are D1-authoritative. */
  DB: D1Database;
  ADMIN_PASSWORD?: string;
  ADMIN_TOKEN?: string;
  ONP_HOST_PRIVATE_KEY?: string;
}

function requireDb(env: Env): D1Database {
  if (!env.DB) {
    throw new Error("D1 database binding (DB) is required");
  }
  return env.DB;
}

// ---------------------------------------------------------------------------
// Entity Interfaces
// ---------------------------------------------------------------------------

export interface UserEntitlement {
  productId: string;
  expiresAt: string | null; // ISO date, or null / "Lifetime" for never
  activatedAt?: string;
  licenseKey?: string | null;
}

export interface UserRecord {
  username: string;
  userRef: string;
  passwordHash: string;
  role?: string; // 'Super Admin' | 'Admin' | 'Product Manager' | 'Support' | 'User'
  status?: string; // 'active' | 'suspended' | 'deactivated'
  entitlements: Array<string | UserEntitlement>;
  isGuest: boolean;
  createdAt?: string;
  lastLoginAt?: string | null;
  boundHwid?: string | null;
  boundIp?: string | null;
  boundDeviceId?: string | null;
  activeSessionToken?: string | null;
  lastHeartbeatAt?: string | null;
  /** Accumulated online time while the loader is connected (seconds). */
  totalPlaySeconds?: number;
  /** Start of the current continuous heartbeat window. */
  playSessionStartedAt?: string | null;
  /** Tenant this account belongs to, if any. */
  ownerId?: string | null;
}

export interface ManifestRecord {
  productId: string;
  version: string;
  executable?: string;
  dependencies?: string[];
  launchArguments?: string;
  downloadUrl?: string;
  sha256?: string;
  sizeBytes?: number;
  isEnabled?: boolean;
  updatedAt?: string;
  allowedChecksums?: string[];
  [key: string]: unknown;
}

export interface ProductFileRecord {
  fileId: string;
  productId: string;
  fileName: string;
  fileType: 'Executable' | 'Dependency' | 'Config';
  version: string;
  sizeBytes: number;
  sha256: string;
  status: 'active' | 'draft' | 'deprecated';
  uploadedAt: string;
  updatedAt: string;
  downloadCount: number;
}

/** Short-lived grant for one encrypted file download. */
export interface RuntimeGrantRecord {
  grantId: string;
  productId: string;
  fileId: string;
  fileName: string;
  username: string;
  sessionToken: string;
  keyB64: string;
  sha256: string;
  sizeBytes: number;
  expiresAt: string;
  downloadCount: number;
  maxDownloads: number;
}

export interface RuntimeFileDescriptor {
  fileName: string;
  grantId: string;
  blobUrl: string;
  /** AES-256 key (base64). Delivered only over ONP. */
  key: string;
  sha256: string;
  sizeBytes: number;
}

export interface ProductVersionRecord {
  productId: string;
  version: string;
  releaseDate: string;
  status: 'Published' | 'Draft' | 'Deprecated' | 'RolledBack';
  releaseNotes: string;
  executable?: string;
  dependencies?: string[];
  minSupportedVersion?: string;
  downloadUrl?: string;
  sha256?: string;
  sizeBytes?: number;
  isCurrent: boolean;
  createdAt: string;
}

export interface LicenseKeyRecord {
  key: string;
  keyId: string;
  productId: string;
  keyType: 'Lifetime' | '30Days' | '7Days' | '1Day' | 'Custom';
  status: 'active' | 'unused' | 'expired' | 'revoked' | 'suspended';
  maxDevices: number;
  usedCount: number;
  usedBy?: string | null;
  deviceHwid?: string | null;
  boundIp?: string | null;
  lastIp?: string | null;
  createdAt: string;
  /** Set on activation for timed keys. "Lifetime" or null means no expiry. */
  expiresAt: string | null;
  /** Days of access granted when the key is first activated. null = lifetime (unless durationHours set). */
  durationDays?: number | null;
  /** Hours of access (supports sub-day custom keys like 1 hour). Takes precedence over durationDays when set. */
  durationHours?: number | null;
  customDays?: number | null;
  customHours?: number | null;
  activatedAt?: string | null;
  lastUsedAt?: string | null;
  notes?: string | null;
  batchId?: string | null;
  isVip?: boolean;
  tier?: 'VIP' | 'Normal';
  boundDevices?: string[];
  suspiciousFlag?: boolean;
}

export function isKeyVip(keyRecord: LicenseKeyRecord | null | undefined): boolean {
  if (!keyRecord) return false;
  if (keyRecord.isVip === true) return true;
  if (keyRecord.tier && keyRecord.tier.toUpperCase() === "VIP") return true;
  const k = (keyRecord.key || "").toUpperCase();
  if (k.includes("VIP")) return true;
  const n = (keyRecord.notes || "").toUpperCase();
  if (n.includes("VIP")) return true;
  return false;
}

export interface ActivityLog {
  id: string;
  type: string;
  username?: string | null;
  productId?: string | null;
  timestamp: string;
  status: 'success' | 'failure' | 'warning' | 'info';
  ip?: string | null;
  userAgent?: string | null;
  details: string;
}

export interface SystemSettings {
  platformName: string;
  requireKeyForProduct: boolean;
  defaultKeyPrefix: string;
  maxKeysPerBatch: number;
  rateLimitPerMinute: number;
  maintenanceMode: boolean;
  allowedUploadExtensions: string[];
  maxUploadSizeMb: number;
  webhookUrl?: string | null;
  webhookEvents?: string[];
  bruteForceLockoutMinutes?: number;
  maxLoginAttempts?: number;
}

export interface LoaderUpdateRecord {
  version: string;
  downloadUrl: string;
  sha256: string;
  sizeBytes?: number;
  mandatory: boolean;
  enabled: boolean;
  releaseNotes?: string;
  publishedAt: string;
  updatedBy?: string;
}

export interface BlacklistRecord {
  id: string;
  type: "hwid" | "ip";
  value: string;
  reason?: string;
  bannedBy?: string;
  ownerId?: string | null;
  createdAt: string;
}

export interface FreezeStateRecord {
  isFrozen: boolean;
  frozenAt?: string | null;
  targetProductId: string;
  notes?: string;
}

type HostRole = "gateway" | "panel" | "legacy";

const KV_KEY = "dz_products";
/** D1 rejects rows over 2 MB, and files are stored as base64 (4/3 of their size). */
const MAX_D1_FILE_BYTES = 1_400_000;
const GATEWAY_HOST = "auth.example.com";
const PANEL_HOST = "auth.example.com";
const ADMIN_SESSION_TTL_SECONDS = 3600 * 12;

const DEFAULT_SETTINGS: SystemSettings = {
  platformName: "OpelaAuth Developer Console",
  requireKeyForProduct: true,
  defaultKeyPrefix: "OPELA-",
  maxKeysPerBatch: 500,
  rateLimitPerMinute: 120,
  maintenanceMode: false,
  allowedUploadExtensions: [".exe", ".sys", ".dll", ".bin", ".json", ".zip"],
  maxUploadSizeMb: 25,
  webhookUrl: null,
  webhookEvents: ["key.created", "key.activated", "key.revoked", "suspicious.keysharing", "login.failed"],
  bruteForceLockoutMinutes: 15,
  maxLoginAttempts: 5,
};

/** Kept empty on purpose — OpelaAuth never ships sample products/keys. */
const SEED_PRODUCTS: CatalogProduct[] = [];

async function getSystemSettings(env: Env): Promise<SystemSettings> {
  await ensureD1ProductColumns(env);
  if (env.DB) {
    try {
      const row = (await env.DB.prepare("SELECT value FROM platform_settings WHERE key = 'system_settings'").first()) as { value?: string } | null;
      if (row?.value) {
        return { ...DEFAULT_SETTINGS, ...JSON.parse(row.value) };
      }
    } catch (err) {
      console.warn("[getSystemSettings D1 error]", err);
    }
  }
  try {
    const s = await env.CATALOG_KV.get("system_settings", "json");
    if (s && typeof s === "object") return { ...DEFAULT_SETTINGS, ...s };
  } catch (err) {
    console.warn("[getSystemSettings KV error]", err);
  }
  return DEFAULT_SETTINGS;
}

async function saveSystemSettings(env: Env, settings: SystemSettings): Promise<void> {
  await ensureD1ProductColumns(env);
  if (env.DB) {
    try {
      await env.DB.prepare(`
        INSERT INTO platform_settings (key, value, updatedAt)
        VALUES ('system_settings', ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updatedAt = excluded.updatedAt
      `).bind(JSON.stringify(settings), new Date().toISOString()).run();
    } catch (err) {
      console.warn("[saveSystemSettings D1 error]", err);
    }
  }
  try {
    await env.CATALOG_KV.put("system_settings", JSON.stringify(settings));
  } catch (kvErr) {
    console.warn("[saveSystemSettings KV put error (quota exceeded, D1 persisted)]", kvErr);
  }
}

async function getAppSetting<T>(env: Env, key: string, fallbackKv?: KVNamespace): Promise<T | null> {
  await ensureD1ProductColumns(env);
  if (env.DB) {
    try {
      const row = await env.DB.prepare("SELECT value FROM platform_settings WHERE key = ?").bind(key).first<{ value: string }>();
      if (row && row.value) {
        return JSON.parse(row.value) as T;
      }
    } catch {}
  }
  if (fallbackKv) {
    try {
      return await fallbackKv.get(key, "json") as T | null;
    } catch {}
  }
  return null;
}

async function saveAppSetting<T>(env: Env, key: string, value: T, fallbackKv?: KVNamespace): Promise<void> {
  await ensureD1ProductColumns(env);
  if (env.DB) {
    try {
      await env.DB.prepare(`
        INSERT INTO platform_settings (key, value, updatedAt)
        VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updatedAt = excluded.updatedAt
      `).bind(key, JSON.stringify(value), new Date().toISOString()).run();
    } catch (err) {
      console.warn("[saveAppSetting D1 error]", err);
    }
  }
  if (fallbackKv) {
    try {
      await fallbackKv.put(key, JSON.stringify(value));
    } catch (kvErr) {
      console.warn(`[saveAppSetting KV put quota warning, key=${key}]`, kvErr);
    }
  }
}

async function getProductManifest(env: Env, productId: string): Promise<ManifestRecord | null> {
  // D1 platform_settings first, then MANIFESTS_KV — never recurse into self.
  return await getAppSetting<ManifestRecord>(env, `manifest:${productId}`, env.MANIFESTS_KV);
}

async function saveProductManifest(env: Env, productId: string, manifest: ManifestRecord): Promise<void> {
  await saveAppSetting(env, `manifest:${productId}`, manifest, env.MANIFESTS_KV);
}

async function getWebhooks(env: Env, ownerId?: string | null): Promise<WebhookEndpointRecord[]> {
  await ensureD1ProductColumns(env);
  return dbGetWebhooks(env, ownerId);
}

async function saveWebhooks(env: Env, list: WebhookEndpointRecord[]): Promise<void> {
  await ensureD1ProductColumns(env);
  return dbSaveWebhooks(env, list);
}

/** Keeps background Discord deliveries alive after the HTTP response is sent. */
let activeExecutionCtx: ExecutionContext | null = null;

async function dispatchWebhook(
  env: Env,
  event: string,
  payload: WebhookDispatchPayload,
): Promise<void> {
  const settings = await getSystemSettings(env);
  return dbDispatchWebhook(env, event, payload, {
    legacyWebhookUrl: settings.webhookUrl,
    legacyWebhookEvents: settings.webhookEvents,
  });
}

/** Fire webhook delivery without blocking the response; uses waitUntil when available. */
function voidWebhook(
  env: Env,
  event: string,
  payload: WebhookDispatchPayload,
): void {
  const task = dispatchWebhook(env, event, payload);
  if (activeExecutionCtx) {
    activeExecutionCtx.waitUntil(task);
  } else {
    void task;
  }
}

/** Throws unless the signed-in license or user is entitled to the product. */
async function assertSessionEntitled(env: Env, userRef: string | null, productId: string): Promise<void> {
  const product = (await getProducts(env)).find((p) => p.id === productId || p.slug === productId);
  const matches = (id: string) => Boolean(product) && (id === product!.id || id === product!.slug);
  if (product && userRef?.startsWith("key:")) {
    const record = await getLicenseKey(env, userRef.slice(4));
    if (record && matches(record.productId)) return;
  } else if (product && userRef) {
    const user = await loadUserByKey(env, `user:${userRef.replace(/^user:/, "").toLowerCase()}`);
    if (user && (await syncActiveEntitlements(env, user)).some((e) => matches(e.productId))) return;
  }
  throw new Error("Product is not entitled.");
}

async function resolveProductOwnerId(env: Env, productId?: string | null): Promise<string | null> {
  if (!productId || productId === "*") return null;
  try {
    const products = await getProducts(env);
    const p = products.find((x) => x.id === productId || x.slug === productId);
    return p?.ownerId || null;
  } catch {
    return null;
  }
}

function normalizeProduct(raw: Partial<CatalogProduct> & { features?: unknown }, index: number): CatalogProduct {
  // New creates without features get panel defaults (steamAutoPause off).
  if (raw.features === undefined && !raw.createdAt) {
    return dbNormalizeProduct({ ...raw, features: { ...DEFAULT_PRODUCT_FEATURES } }, index);
  }
  return dbNormalizeProduct(raw, index);
}

function toPublicProduct(p: CatalogProduct): CatalogProduct {
  return dbToPublicProduct(p);
}

async function getBlacklists(env: Env, ownerId?: string | null): Promise<BlacklistRecord[]> {
  try {
    if (env.DB) {
      try {
        const query = ownerId
          ? "SELECT * FROM blacklists WHERE ownerId = ? ORDER BY createdAt DESC"
          : "SELECT * FROM blacklists ORDER BY createdAt DESC";
        const stmt = ownerId ? env.DB.prepare(query).bind(ownerId) : env.DB.prepare(query);
        const { results } = await stmt.all<Record<string, unknown>>();
        if (results && results.length > 0) {
          return results.map((r) => ({
            id: String(r.id),
            type: (r.type === "ip" ? "ip" : "hwid") as "hwid" | "ip",
            value: String(r.value),
            reason: r.reason ? String(r.reason) : undefined,
            bannedBy: r.bannedBy ? String(r.bannedBy) : undefined,
            ownerId: r.ownerId ? String(r.ownerId) : null,
            createdAt: String(r.createdAt),
          }));
        }
      } catch {}
    }
    const kvList = ((await env.CATALOG_KV.get("blacklists:list", "json")) || []) as BlacklistRecord[];
    if (Array.isArray(kvList)) {
      if (ownerId) return kvList.filter((b) => b.ownerId === ownerId);
      return kvList;
    }
    return [];
  } catch {
    return [];
  }
}

async function saveBlacklistRecord(env: Env, record: BlacklistRecord): Promise<void> {
  if (env.DB) {
    try {
      await env.DB.prepare(
        `INSERT INTO blacklists (id, type, value, reason, bannedBy, ownerId, createdAt)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           type = excluded.type,
           value = excluded.value,
           reason = excluded.reason,
           bannedBy = excluded.bannedBy,
           ownerId = excluded.ownerId`
      ).bind(
        record.id,
        record.type,
        record.value.trim().toLowerCase(),
        record.reason || null,
        record.bannedBy || null,
        record.ownerId || null,
        record.createdAt
      ).run();
    } catch {}
  }
  const list = await getBlacklists(env);
  const idx = list.findIndex((b) => b.id === record.id);
  if (idx !== -1) list[idx] = record;
  else list.unshift(record);
  try {
    await env.CATALOG_KV.put("blacklists:list", JSON.stringify(list));
  } catch (kvErr) {
    console.warn("[saveBlacklistRecord KV put quota warning, D1 persisted]", kvErr);
  }
}

async function deleteBlacklistRecord(env: Env, id: string): Promise<boolean> {
  if (env.DB) {
    try {
      await env.DB.prepare("DELETE FROM blacklists WHERE id = ?").bind(id).run();
    } catch {}
  }
  const list = await getBlacklists(env);
  const filtered = list.filter((b) => b.id !== id);
  if (filtered.length !== list.length) {
    try {
      await env.CATALOG_KV.put("blacklists:list", JSON.stringify(filtered));
    } catch (kvErr) {
      console.warn("[deleteBlacklistRecord KV put quota warning, D1 persisted]", kvErr);
    }
    return true;
  }
  return false;
}

async function checkBlacklist(
  env: Env,
  hwid?: string | null,
  ip?: string | null,
  ownerId?: string | null,
): Promise<{ isBanned: boolean; reason?: string }> {
  // Global bans (ownerId null) always apply; tenant bans only apply to that owner.
  const list = await getBlacklists(env);
  if (!list.length) return { isBanned: false };

  const cleanHwid = (hwid || "").trim().toLowerCase();
  const cleanIp = (ip || "").trim().toLowerCase();

  for (const b of list) {
    const banOwner = b.ownerId || null;
    if (banOwner && ownerId && banOwner !== ownerId) continue;
    if (banOwner && !ownerId) continue; // tenant-scoped ban ignored until product owner known

    const val = b.value.trim().toLowerCase();
    if (b.type === "hwid" && cleanHwid && cleanHwid === val) {
      return { isBanned: true, reason: b.reason || "Device hardware ID has been banned." };
    }
    if (b.type === "ip" && cleanIp && cleanIp === val) {
      return { isBanned: true, reason: b.reason || "IP address has been banned." };
    }
  }
  return { isBanned: false };
}

async function getResellers(env: Env, ownerId?: string | null): Promise<ResellerRecord[]> {
  return dbGetResellers(env, ownerId);
}

async function saveResellerRecord(env: Env, record: ResellerRecord): Promise<void> {
  return dbSaveResellerRecord(env, record);
}

async function deleteResellerRecord(env: Env, id: string): Promise<boolean> {
  return dbDeleteResellerRecord(env, id);
}

/** Schema is owned by wrangler D1 migrations — no runtime ALTER TABLE. */
async function ensureD1ProductColumns(env: Env): Promise<void> {
  requireDb(env);
}

async function getProducts(env: Env, ownerId?: string | null): Promise<CatalogProduct[]> {
  requireDb(env);
  return dbGetProducts(env, ownerId);
}

async function safeKvList(
  kv: KVNamespace,
  options: { prefix: string; limit?: number; cursor?: string }
): Promise<{ keys: { name: string }[]; list_complete: boolean; cursor?: string }> {
  try {
    const res = await kv.list(options);
    return res;
  } catch (err) {
    console.warn(`[safeKvList] KV list failed or quota exceeded for prefix "${options.prefix}":`, err);
    return { keys: [], list_complete: true, cursor: "" };
  }
}

async function getIndexedLicenseKeys(env: Env): Promise<string[]> {
  try {
    let index = await env.CATALOG_KV.get("index:license_keys", "json") as string[] | null;
    if (Array.isArray(index) && index.length > 0) {
      return index;
    }
    const listRes = await safeKvList(env.CATALOG_KV, { prefix: "license:" });
    const keys = Array.from(new Set(listRes.keys.map((k) => k.name.replace(/^license:/, ""))));
    if (keys.length > 0) {
      try {
        await env.CATALOG_KV.put("index:license_keys", JSON.stringify(keys));
      } catch {}
      return keys;
    }
    return [];
  } catch {
    return [];
  }
}

async function addLicenseKeyToIndex(env: Env, key: string): Promise<void> {
  try {
    const clean = key.trim().toUpperCase();
    if (!clean) return;
    let index = await env.CATALOG_KV.get("index:license_keys", "json") as string[] | null;
    if (!Array.isArray(index)) index = [];
    if (!index.includes(clean)) {
      index.unshift(clean);
      await env.CATALOG_KV.put("index:license_keys", JSON.stringify(index));
    }
  } catch (err) {
    console.warn("[addLicenseKeyToIndex] error:", err);
  }
}

async function addMultipleLicenseKeysToIndex(env: Env, keys: string[]): Promise<void> {
  try {
    let index = await env.CATALOG_KV.get("index:license_keys", "json") as string[] | null;
    if (!Array.isArray(index)) index = [];
    const set = new Set(index);
    for (const k of keys) {
      const clean = k.trim().toUpperCase();
      if (clean) set.add(clean);
    }
    await env.CATALOG_KV.put("index:license_keys", JSON.stringify(Array.from(set)));
  } catch (err) {
    console.warn("[addMultipleLicenseKeysToIndex] error:", err);
  }
}

async function removeLicenseKeyFromIndex(env: Env, key: string): Promise<void> {
  try {
    const clean = key.trim().toUpperCase();
    let index = await env.CATALOG_KV.get("index:license_keys", "json") as string[] | null;
    if (Array.isArray(index)) {
      index = index.filter((k) => k !== clean);
      await env.CATALOG_KV.put("index:license_keys", JSON.stringify(index));
    }
  } catch (err) {
    console.warn("[removeLicenseKeyFromIndex] error:", err);
  }
}

async function getIndexedUsers(env: Env): Promise<string[]> {
  try {
    let index = await env.USERS_KV.get("index:users", "json") as string[] | null;
    if (Array.isArray(index) && index.length > 0) {
      return index;
    }
    const listRes = await safeKvList(env.USERS_KV, { prefix: "user:" });
    const users = Array.from(new Set(listRes.keys.map((k) => k.name.replace(/^user:/, ""))));
    if (users.length > 0) {
      try {
        await env.USERS_KV.put("index:users", JSON.stringify(users));
      } catch {}
      return users;
    }
    return [];
  } catch {
    return [];
  }
}

async function addUserToIndex(env: Env, username: string): Promise<void> {
  try {
    const clean = username.trim().toLowerCase();
    if (!clean) return;
    let index = await env.USERS_KV.get("index:users", "json") as string[] | null;
    if (!Array.isArray(index)) index = [];
    if (!index.includes(clean)) {
      index.unshift(clean);
      await env.USERS_KV.put("index:users", JSON.stringify(index));
    }
  } catch (err) {
    console.warn("[addUserToIndex] error:", err);
  }
}

async function removeUserFromIndex(env: Env, username: string): Promise<void> {
  try {
    const clean = username.trim().toLowerCase();
    let index = await env.USERS_KV.get("index:users", "json") as string[] | null;
    if (Array.isArray(index)) {
      index = index.filter((u) => u !== clean);
      await env.USERS_KV.put("index:users", JSON.stringify(index));
    }
  } catch (err) {
    console.warn("[removeUserFromIndex] error:", err);
  }
}

// ---------------------------------------------------------------------------
// D1 Database Core Storage Helpers (100,000 writes/day & 5M reads/day)
// ---------------------------------------------------------------------------

async function getLicenseKey(env: Env, key: string): Promise<LicenseKeyRecord | null> {
  const clean = key.trim().toUpperCase();
  if (!clean) return null;
  const db = requireDb(env);
  let row = await db.prepare("SELECT * FROM license_keys WHERE key = ?").bind(clean).first<Record<string, unknown>>();

  // Exact match only — no fuzzy prefix resolution in production.
  if (!row) return null;

  let isVip = Boolean(row.isVip);
  let boundIp = row.boundIp ? String(row.boundIp) : null;
  let lastIp = row.lastIp ? String(row.lastIp) : null;
  if (typeof row.dataJson === "string") {
    try {
      const extra = JSON.parse(row.dataJson);
      if (extra.isVip) isVip = true;
      if (!boundIp && extra.boundIp) boundIp = String(extra.boundIp);
      if (!lastIp && extra.lastIp) lastIp = String(extra.lastIp);
    } catch {}
  }
  if (!isVip) {
    const kStr = String(row.key || "").toUpperCase();
    const nStr = String(row.notes || "").toUpperCase();
    if (kStr.includes("VIP") || nStr.includes("VIP")) isVip = true;
  }

  return {
    key: String(row.key),
    keyId: String(row.keyId || crypto.randomUUID()),
    productId: String(row.productId || "*"),
    keyType: (row.keyType as LicenseKeyRecord["keyType"]) || "Lifetime",
    status: (row.status as LicenseKeyRecord["status"]) || "active",
    maxDevices: Number(row.maxDevices) || 1,
    usedCount: Number(row.usedCount) || 0,
    usedBy: row.usedBy ? String(row.usedBy) : null,
    deviceHwid: row.deviceHwid ? String(row.deviceHwid) : null,
    boundIp,
    lastIp,
    isVip,
    tier: (isVip ? "VIP" : "Normal") as "VIP" | "Normal",
    expiresAt: readKeyExpiry(row.expiresAt),
    durationHours: row.durationHours != null ? Number(row.durationHours) : null,
    durationDays: row.durationDays != null ? Number(row.durationDays) : null,
    customDays: row.customDays != null ? Number(row.customDays) : null,
    customHours: row.customHours != null ? Number(row.customHours) : null,
    activatedAt: row.activatedAt ? String(row.activatedAt) : null,
    lastUsedAt: row.lastUsedAt ? String(row.lastUsedAt) : null,
    notes: row.notes ? String(row.notes) : "",
    batchId: row.batchId ? String(row.batchId) : null,
    createdAt: String(row.createdAt || new Date().toISOString()),
  };
}

async function saveLicenseKey(env: Env, record: LicenseKeyRecord): Promise<void> {
  const cleanKey = record.key.trim().toUpperCase();
  const isVip = isKeyVip(record);
  const db = requireDb(env);
  await db.prepare(`
    INSERT INTO license_keys (
      key, keyId, productId, keyType, status, maxDevices, usedCount, usedBy,
      deviceHwid, boundIp, lastIp, isVip, expiresAt, durationHours, durationDays, customDays, customHours,
      activatedAt, lastUsedAt, notes, batchId, createdAt, dataJson
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET
      productId = excluded.productId,
      keyType = excluded.keyType,
      status = excluded.status,
      maxDevices = excluded.maxDevices,
      usedCount = excluded.usedCount,
      usedBy = excluded.usedBy,
      deviceHwid = excluded.deviceHwid,
      boundIp = excluded.boundIp,
      lastIp = excluded.lastIp,
      isVip = excluded.isVip,
      expiresAt = excluded.expiresAt,
      durationHours = excluded.durationHours,
      durationDays = excluded.durationDays,
      customDays = excluded.customDays,
      customHours = excluded.customHours,
      activatedAt = excluded.activatedAt,
      lastUsedAt = excluded.lastUsedAt,
      notes = excluded.notes,
      batchId = excluded.batchId,
      dataJson = excluded.dataJson
  `).bind(
    cleanKey,
    record.keyId || crypto.randomUUID(),
    record.productId || "*",
    record.keyType || "Lifetime",
    record.status || "unused",
    record.maxDevices || 1,
    record.usedCount || 0,
    record.usedBy || null,
    record.deviceHwid || null,
    record.boundIp || null,
    record.lastIp || null,
    isVip ? 1 : 0,
    record.expiresAt || null,
    record.durationHours ?? null,
    record.durationDays ?? null,
    record.customDays ?? null,
    record.customHours ?? null,
    record.activatedAt || null,
    record.lastUsedAt || null,
    record.notes || "",
    record.batchId || null,
    record.createdAt || new Date().toISOString(),
    JSON.stringify({ ...record, isVip, tier: isVip ? "VIP" : "Normal" }),
  ).run();
}

async function listAllLicenseKeys(env: Env, ownerId?: string | null): Promise<LicenseKeyRecord[]> {
  if (env.DB) {
    try {
      let query = "SELECT * FROM license_keys";
      const params: unknown[] = [];
      if (ownerId) {
        query += " WHERE productId IN (SELECT id FROM products WHERE ownerId = ?)";
        params.push(ownerId);
      }
      query += " ORDER BY createdAt DESC";
      const stmt = env.DB.prepare(query);
      const { results } = params.length > 0
        ? await stmt.bind(...params).all<Record<string, unknown>>()
        : await stmt.all<Record<string, unknown>>();
      if (results && results.length > 0) {
        return results.map((row) => {
          let isVip = Boolean(row.isVip);
          let boundIp = row.boundIp ? String(row.boundIp) : null;
          let lastIp = row.lastIp ? String(row.lastIp) : null;
          if (typeof row.dataJson === "string") {
            try {
              const extra = JSON.parse(row.dataJson);
              if (extra.isVip) isVip = true;
              if (!boundIp && extra.boundIp) boundIp = String(extra.boundIp);
              if (!lastIp && extra.lastIp) lastIp = String(extra.lastIp);
            } catch {}
          }
          if (!isVip) {
            const kStr = String(row.key || "").toUpperCase();
            const nStr = String(row.notes || "").toUpperCase();
            if (kStr.includes("VIP") || nStr.includes("VIP")) isVip = true;
          }

          return {
            key: String(row.key),
            keyId: String(row.keyId || crypto.randomUUID()),
            productId: String(row.productId || "*"),
            keyType: (row.keyType as LicenseKeyRecord["keyType"]) || "Lifetime",
            status: (row.status as LicenseKeyRecord["status"]) || "active",
            maxDevices: Number(row.maxDevices) || 1,
            usedCount: Number(row.usedCount) || 0,
            usedBy: row.usedBy ? String(row.usedBy) : null,
            deviceHwid: row.deviceHwid ? String(row.deviceHwid) : null,
            boundIp,
            lastIp,
            isVip,
            tier: (isVip ? "VIP" : "Normal") as "VIP" | "Normal",
            expiresAt: readKeyExpiry(row.expiresAt),
            durationHours: row.durationHours != null ? Number(row.durationHours) : null,
            durationDays: row.durationDays != null ? Number(row.durationDays) : null,
            customDays: row.customDays != null ? Number(row.customDays) : null,
            customHours: row.customHours != null ? Number(row.customHours) : null,
            activatedAt: row.activatedAt ? String(row.activatedAt) : null,
            lastUsedAt: row.lastUsedAt ? String(row.lastUsedAt) : null,
            notes: row.notes ? String(row.notes) : "",
            batchId: row.batchId ? String(row.batchId) : null,
            createdAt: String(row.createdAt || new Date().toISOString()),
          };
        });
      }
    } catch (err) {
      console.warn("[listAllLicenseKeys D1 error]", err);
    }
  }

  const keyNames = await getIndexedLicenseKeys(env);
  const keys = await Promise.all(
    keyNames.map(async (k) => {
      try {
        return (await env.CATALOG_KV.get(`license:${k}`, "json")) as LicenseKeyRecord | null;
      } catch {
        return null;
      }
    }),
  );
  let validKeys = keys.filter(Boolean) as LicenseKeyRecord[];
  if (ownerId) {
    const products = await getProducts(env, ownerId);
    const prodIds = new Set(products.map((p) => p.id));
    validKeys = validKeys.filter((k) => prodIds.has(k.productId));
  }
  return validKeys;
}

/** Heartbeat bookkeeping. Column-level so it cannot undo a concurrent revoke or extension. */
async function touchLicenseKey(env: Env, key: string, nowIso: string, ip: string): Promise<void> {
  await requireDb(env).prepare(
    `UPDATE license_keys SET lastUsedAt = ?, lastIp = COALESCE(?, lastIp), boundIp = COALESCE(boundIp, ?)
     WHERE key = ?`,
  ).bind(nowIso, ip || null, ip || null, key).run();
}

async function expireLicenseKey(env: Env, key: string): Promise<void> {
  await requireDb(env).prepare("UPDATE license_keys SET status = 'expired' WHERE key = ? AND status = 'active'")
    .bind(key).run();
}

async function deleteLicenseKey(env: Env, key: string): Promise<void> {
  const clean = key.trim().toUpperCase();
  if (env.DB) {
    try {
      await env.DB.prepare("DELETE FROM license_keys WHERE key = ?").bind(clean).run();
    } catch (err) {
      console.warn("[deleteLicenseKey D1 error]", err);
    }
  }
  try {
    await env.CATALOG_KV.delete(`license:${clean}`);
  } catch {}
  await removeLicenseKeyFromIndex(env, clean);
}

async function revokeLicenseKey(env: Env, key: string, adminUsername = "Admin"): Promise<LicenseKeyRecord | null> {
  const clean = key.trim().toUpperCase();
  const record = await getLicenseKey(env, clean);
  if (!record) return null;

  record.status = "revoked";
  await saveLicenseKey(env, record);
  await killLicenseSessions(env, clean);

  if (record.usedBy) {
    try {
      const user = await loadUserByKey(env, `user:${record.usedBy.toLowerCase()}`);
      if (user && record.productId) {
        user.entitlements = normalizeEntitlements(user.entitlements).filter((entry) => entry.productId !== record.productId);
        await saveUserRecord(env, user);
      }
    } catch (userErr) {
      console.warn("[revoke user entitlement error]", userErr);
    }
  }

  let revokeOwnerId: string | null = null;
  try {
    const products = await getProducts(env);
    const p = products.find((x) => x.id === record.productId || x.slug === record.productId);
    revokeOwnerId = p?.ownerId || null;
  } catch { /* ignore */ }

  void logActivity(env, {
    type: "key_revoked",
    username: adminUsername,
    productId: record.productId,
    status: "warning",
    details: `Revoked key ${clean.slice(0, 10)}... (User: ${record.usedBy || "None"})`,
  });

  voidWebhook(env, "key.revoked", {
    title: "⛔ License Key Revoked",
    description: `License key \`${clean}\` has been revoked by \`${adminUsername}\`.`,
    color: 0xff4d4f,
    fields: [
      { name: "Key", value: `\`${clean}\``, inline: true },
      { name: "Product", value: record.productId || "Universal", inline: true },
      { name: "Revoked By", value: adminUsername, inline: true },
    ],
    ownerId: revokeOwnerId,
  });

  return record;
}

async function unrevokeLicenseKey(env: Env, key: string, adminUsername = "Admin"): Promise<LicenseKeyRecord | null> {
  const clean = key.trim().toUpperCase();
  const record = await getLicenseKey(env, clean);
  if (!record) return null;

  const nowMs = Date.now();
  let nextStatus: "active" | "unused" | "expired" = "active";
  if (!record.activatedAt && !record.deviceHwid && (!record.usedCount || record.usedCount === 0)) {
    nextStatus = "unused";
  } else if (record.expiresAt && !isLifetimeExpiry(record.expiresAt) && Date.parse(record.expiresAt) < nowMs) {
    nextStatus = "expired";
  } else {
    nextStatus = "active";
  }

  record.status = nextStatus;
  await saveLicenseKey(env, record);

  if (record.usedBy && record.productId) {
    try {
      const user = await loadUserByKey(env, `user:${record.usedBy.toLowerCase()}`);
      if (user) {
        const ents = normalizeEntitlements(user.entitlements);
        if (!ents.some((e) => e.productId === record.productId)) {
          ents.push({
            productId: record.productId,
            expiresAt: record.expiresAt,
            licenseKey: record.key,
            activatedAt: record.activatedAt || new Date().toISOString(),
          });
          user.entitlements = ents;
          await saveUserRecord(env, user);
        }
      }
    } catch (userErr) {
      console.warn("[unrevoke user entitlement error]", userErr);
    }
  }

  void logActivity(env, {
    type: "key_unrevoked",
    username: adminUsername,
    productId: record.productId,
    status: "success",
    details: `Unrevoked key ${clean.slice(0, 10)}... (Status restored to: ${nextStatus})`,
  });

  return record;
}

// ---------------------------------------------------------------------------
// D1 Session Management Helpers (D1-backed to avoid KV daily limits)
// ---------------------------------------------------------------------------

async function saveSessionRecord(
  env: Env,
  token: string,
  data: Record<string, unknown>,
  ttlSeconds = SESSION_TTL_SECONDS,
): Promise<void> {
  // `expiresAt` on license sessions is the license expiry, so session lifetime has its own field.
  data = { ...data, sessionExpiresAt: new Date(Date.now() + ttlSeconds * 1000).toISOString() };
  if (env.DB) {
    try {
      await env.DB.prepare(`
        INSERT INTO sessions (
          token, userRef, username, key, productId, role, hwid, deviceId, ip,
          createdAt, lastHeartbeatAt, expiresAt, dataJson
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(token) DO UPDATE SET
          userRef = excluded.userRef,
          username = excluded.username,
          key = excluded.key,
          productId = excluded.productId,
          role = excluded.role,
          hwid = excluded.hwid,
          deviceId = excluded.deviceId,
          ip = excluded.ip,
          lastHeartbeatAt = excluded.lastHeartbeatAt,
          expiresAt = excluded.expiresAt,
          dataJson = excluded.dataJson
      `).bind(
        token,
        String(data.userRef || ""),
        String(data.username || ""),
        data.key ? String(data.key) : null,
        data.productId ? String(data.productId) : null,
        data.role ? String(data.role) : "User",
        data.hwid ? String(data.hwid) : null,
        data.deviceId ? String(data.deviceId) : null,
        data.ip ? String(data.ip) : null,
        String(data.createdAt || new Date().toISOString()),
        String(data.lastHeartbeatAt || new Date().toISOString()),
        data.expiresAt ? String(data.expiresAt) : null,
        JSON.stringify(data),
      ).run();
    } catch (err) {
      console.warn("[saveSessionRecord D1 error]", err);
    }
  }

  try {
    await env.SESSIONS_KV.put(`session:${token}`, JSON.stringify(data), { expirationTtl: ttlSeconds });
  } catch (kvErr) {
    console.warn("[saveSessionRecord KV fallback error]", kvErr);
  }
}

function isSessionExpired(session: Record<string, unknown>): boolean {
  const explicit = Date.parse(String(session.sessionExpiresAt || ""));
  if (!Number.isNaN(explicit)) return explicit <= Date.now();
  // Rows written before sessionExpiresAt existed.
  const last = Date.parse(String(session.lastHeartbeatAt || session.createdAt || ""));
  return Number.isNaN(last) || last + SESSION_TTL_SECONDS * 1000 <= Date.now();
}

async function getSessionRecord(env: Env, token: string): Promise<Record<string, unknown> | null> {
  const session = await readSessionRecord(env, token);
  if (!session) return null;
  if (isSessionExpired(session)) {
    await deleteSessionRecord(env, token);
    return null;
  }
  return session;
}

async function readSessionRecord(env: Env, token: string): Promise<Record<string, unknown> | null> {
  if (!token) return null;
  if (env.DB) {
    try {
      const row = await env.DB.prepare("SELECT * FROM sessions WHERE token = ?").bind(token).first<Record<string, unknown>>();
      if (row) {
        if (row.dataJson) {
          try {
            return JSON.parse(String(row.dataJson)) as Record<string, unknown>;
          } catch {}
        }
        return {
          userRef: String(row.userRef),
          username: String(row.username),
          key: row.key ? String(row.key) : undefined,
          productId: row.productId ? String(row.productId) : undefined,
          role: row.role ? String(row.role) : "User",
          hwid: row.hwid ? String(row.hwid) : undefined,
          deviceId: row.deviceId ? String(row.deviceId) : undefined,
          ip: row.ip ? String(row.ip) : null,
          createdAt: String(row.createdAt),
          lastHeartbeatAt: String(row.lastHeartbeatAt),
          expiresAt: row.expiresAt ? String(row.expiresAt) : null,
        };
      }
      // Deleted in D1 means revoked: never revive it from the KV mirror.
      return null;
    } catch (err) {
      console.warn("[getSessionRecord D1 error]", err);
    }
  }

  try {
    return (await env.SESSIONS_KV.get(`session:${token}`, "json")) as Record<string, unknown> | null;
  } catch {
    return null;
  }
}

async function deleteSessionRecord(env: Env, token: string): Promise<void> {
  if (!token) return;
  if (env.DB) {
    try {
      await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run();
    } catch (err) {
      console.warn("[deleteSessionRecord D1 error]", err);
    }
  }

  try {
    await env.SESSIONS_KV.delete(`session:${token}`);
  } catch {}
}

async function killLicenseSessions(env: Env, licenseKey: string): Promise<void> {
  const clean = licenseKey.trim().toUpperCase();
  if (!clean) return;
  if (env.DB) {
    try {
      const { results } = await env.DB.prepare(
        "SELECT token FROM sessions WHERE key = ? OR userRef = ? OR username = ?"
      ).bind(clean, `key:${clean}`, clean).all<{ token: string }>();
      if (results && results.length > 0) {
        for (const row of results) {
          if (row.token) {
            try { await env.SESSIONS_KV.delete(`session:${row.token}`); } catch {}
          }
        }
      }
      await env.DB.prepare("DELETE FROM sessions WHERE key = ? OR userRef = ? OR username = ?")
        .bind(clean, `key:${clean}`, clean)
        .run();
    } catch (err) {
      console.warn("[killLicenseSessions D1 error]", err);
    }
  }
}

async function killUserSessions(env: Env, username: string, keepToken = ""): Promise<void> {
  const clean = username.trim().toLowerCase();
  if (!clean) return;
  const userRef = `user:${clean}`;
  if (env.DB) {
    try {
      const { results } = await env.DB.prepare(
        "SELECT token FROM sessions WHERE (LOWER(username) = ? OR LOWER(userRef) = ?) AND token != ?"
      ).bind(clean, userRef, keepToken).all<{ token: string }>();
      if (results && results.length > 0) {
        for (const row of results) {
          if (row.token) {
            try { await env.SESSIONS_KV.delete(`session:${row.token}`); } catch {}
          }
        }
      }
      await env.DB.prepare("DELETE FROM sessions WHERE (LOWER(username) = ? OR LOWER(userRef) = ?) AND token != ?")
        .bind(clean, userRef, keepToken)
        .run();
    } catch (err) {
      console.warn("[killUserSessions D1 error]", err);
    }
  }
}

async function saveProductFileBlob(env: Env, record: ProductFileRecord, dataBase64: string): Promise<void> {
  const db = requireDb(env);
  await db.prepare(`
    INSERT INTO product_file_blobs (
      productId, fileId, fileName, fileType, version, sizeBytes, sha256, status,
      dataBase64, uploadedAt, updatedAt, downloadCount
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(productId, fileId) DO UPDATE SET
      fileName = excluded.fileName,
      fileType = excluded.fileType,
      version = excluded.version,
      sizeBytes = excluded.sizeBytes,
      sha256 = excluded.sha256,
      status = excluded.status,
      dataBase64 = excluded.dataBase64,
      updatedAt = excluded.updatedAt,
      downloadCount = excluded.downloadCount
  `).bind(
    record.productId,
    record.fileId,
    record.fileName,
    record.fileType,
    record.version,
    record.sizeBytes,
    record.sha256,
    record.status,
    dataBase64,
    record.uploadedAt,
    record.updatedAt,
    record.downloadCount || 0,
  ).run();

  // Best-effort KV mirror for older readers (ignore free-tier write caps).
  try {
    await env.CATALOG_KV.put(`file_meta:${record.productId}:${record.fileId}`, JSON.stringify(record));
  } catch (err) {
    console.warn("[saveProductFileBlob] KV meta mirror skipped:", err);
  }
}

async function deleteProductFileBlob(env: Env, productId: string, fileId: string): Promise<void> {
  try {
    await requireDb(env).prepare(
      "DELETE FROM product_file_blobs WHERE productId = ? AND fileId = ?",
    ).bind(productId, fileId).run();
  } catch (err) {
    console.warn("[deleteProductFileBlob] D1 delete failed:", err);
  }
  try {
    await env.CATALOG_KV.delete(`file_meta:${productId}:${fileId}`);
    await env.CATALOG_KV.delete(`file_data:${productId}:${fileId}`);
  } catch {}
}

async function getProductFileBlobBase64(env: Env, productId: string, fileId: string): Promise<string | null> {
  try {
    const row = await requireDb(env).prepare(
      "SELECT dataBase64 FROM product_file_blobs WHERE productId = ? AND fileId = ?",
    ).bind(productId, fileId).first<{ dataBase64: string }>();
    if (row?.dataBase64) return row.dataBase64;
  } catch (err) {
    console.warn("[getProductFileBlobBase64] D1 read failed:", err);
  }
  try {
    return await env.CATALOG_KV.get(`file_data:${productId}:${fileId}`, "text");
  } catch {
    return null;
  }
}

async function listProductFileRecords(env: Env, productId: string): Promise<ProductFileRecord[]> {
  const out: ProductFileRecord[] = [];
  try {
    const { results } = await requireDb(env).prepare(
      `SELECT productId, fileId, fileName, fileType, version, sizeBytes, sha256, status,
              uploadedAt, updatedAt, downloadCount
       FROM product_file_blobs WHERE productId = ? ORDER BY uploadedAt DESC`,
    ).bind(productId).all<ProductFileRecord>();
    if (results?.length) {
      for (const row of results) out.push(row);
    }
  } catch (err) {
    console.warn("[listProductFileRecords] D1 list failed:", err);
  }

  if (out.length > 0) return out;

  const list = await safeKvList(env.CATALOG_KV, { prefix: `file_meta:${productId}:` });
  for (const key of list.keys) {
    const meta = (await env.CATALOG_KV.get(key.name, "json")) as ProductFileRecord | null;
    if (meta) out.push(meta);
  }
  return out;
}

async function getProductFileRecord(env: Env, productId: string, fileId: string): Promise<ProductFileRecord | null> {
  try {
    const row = await requireDb(env).prepare(
      `SELECT productId, fileId, fileName, fileType, version, sizeBytes, sha256, status,
              uploadedAt, updatedAt, downloadCount
       FROM product_file_blobs WHERE productId = ? AND fileId = ?`,
    ).bind(productId, fileId).first<ProductFileRecord>();
    if (row) return row;
  } catch {}
  return await env.CATALOG_KV.get(`file_meta:${productId}:${fileId}`, "json") as ProductFileRecord | null;
}

async function bumpProductFileDownloadCount(env: Env, productId: string, fileId: string): Promise<void> {
  try {
    await requireDb(env).prepare(
      "UPDATE product_file_blobs SET downloadCount = downloadCount + 1, updatedAt = ? WHERE productId = ? AND fileId = ?",
    ).bind(new Date().toISOString(), productId, fileId).run();
  } catch {}
  try {
    const meta = await env.CATALOG_KV.get(`file_meta:${productId}:${fileId}`, "json") as ProductFileRecord | null;
    if (meta) {
      meta.downloadCount = (meta.downloadCount || 0) + 1;
      await env.CATALOG_KV.put(`file_meta:${productId}:${fileId}`, JSON.stringify(meta));
    }
  } catch {}
}

async function findProductFileByName(
  env: Env,
  productId: string,
  fileName: string,
): Promise<ProductFileRecord | null> {
  const wanted = fileName.trim().toLowerCase();
  if (!wanted) return null;

  try {
    const row = await requireDb(env).prepare(
      `SELECT productId, fileId, fileName, fileType, version, sizeBytes, sha256, status,
              uploadedAt, updatedAt, downloadCount
       FROM product_file_blobs
       WHERE productId = ? AND lower(fileName) = ? AND status != 'deprecated'
       ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, uploadedAt DESC
       LIMIT 1`,
    ).bind(productId, wanted).first<ProductFileRecord>();
    if (row) return row;
  } catch (err) {
    console.warn("[findProductFileByName] D1 lookup failed:", err);
  }

  const direct = await env.CATALOG_KV.get(`file_meta:${productId}:${fileName.trim()}`, "json") as ProductFileRecord | null;
  if (direct) return direct;

  const list = await safeKvList(env.CATALOG_KV, { prefix: `file_meta:${productId}:` });
  let fallback: ProductFileRecord | null = null;

  for (const key of list.keys) {
    const meta = (await env.CATALOG_KV.get(key.name, "json")) as ProductFileRecord | null;
    if (!meta || meta.fileName.trim().toLowerCase() !== wanted) {
      continue;
    }
    if (meta.status === "active") {
      return meta;
    }
    fallback ??= meta;
  }

  return fallback;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function listProductFileMetas(env: Env, productId: string): Promise<ProductFileRecord[]> {
  const files = await listProductFileRecords(env, productId);
  return files.filter((meta) => meta.status === "active");
}

async function issueRuntimeDelivery(
  env: Env,
  productId: string,
  username: string,
  sessionToken: string,
): Promise<RuntimeFileDescriptor[]> {
  const files = await listProductFileMetas(env, productId);
  const out: RuntimeFileDescriptor[] = [];
  const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();
  const createdAt = new Date().toISOString();
  const db = requireDb(env);

  // Drop expired grants opportunistically (best-effort).
  try {
    await db.prepare("DELETE FROM runtime_grants WHERE expiresAt < ?").bind(createdAt).run();
  } catch {}

  for (const meta of files) {
    const grantId = crypto.randomUUID().replace(/-/g, "");
    const keyBytes = crypto.getRandomValues(new Uint8Array(32));
    const keyB64 = bytesToBase64(keyBytes);

    await db.prepare(`
      INSERT INTO runtime_grants (
        grantId, productId, fileId, fileName, username, sessionToken,
        keyB64, sha256, sizeBytes, expiresAt, downloadCount, maxDownloads, createdAt
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 3, ?)
    `).bind(
      grantId,
      productId,
      meta.fileId,
      meta.fileName,
      username,
      sessionToken,
      keyB64,
      meta.sha256,
      meta.sizeBytes,
      expiresAt,
      createdAt,
    ).run();

    out.push({
      fileName: meta.fileName,
      grantId,
      blobUrl: `https://${GATEWAY_HOST}/api/blob/${grantId}`,
      key: keyB64,
      sha256: meta.sha256,
      sizeBytes: meta.sizeBytes,
    });
  }

  return out;
}

async function serveRuntimeBlob(
  request: Request,
  env: Env,
  grantIdRaw: string,
): Promise<Response> {
  if (!hasClientHeader(request)) {
    return jsonResponse({ error: "Loader client required." }, 403);
  }

  const grantId = decodeURIComponent(grantIdRaw).trim();
  if (!grantId) {
    return jsonResponse({ error: "grantId is required." }, 400);
  }

  const bearer = readBearerToken(request);
  if (!bearer) {
    return jsonResponse({ error: "Not authenticated." }, 401);
  }

  const session = await resolveLoaderUserSession(request, env);
  if (!session) {
    return jsonResponse({ error: "Not authenticated." }, 401);
  }

  let grant: RuntimeGrantRecord | null = null;
  try {
    grant = await requireDb(env).prepare(
      `SELECT grantId, productId, fileId, fileName, username, sessionToken,
              keyB64, sha256, sizeBytes, expiresAt, downloadCount, maxDownloads
       FROM runtime_grants WHERE grantId = ?`,
    ).bind(grantId).first<RuntimeGrantRecord>();
  } catch (err) {
    console.warn("[serveRuntimeBlob] D1 grant lookup failed:", err);
  }
  if (!grant) {
    // Legacy KV fallback (pre-migration grants).
    try {
      grant = await env.CATALOG_KV.get(`runtime_grant:${grantId}`, "json") as RuntimeGrantRecord | null;
    } catch {}
  }
  if (!grant) {
    return jsonResponse({ error: "Grant not found or expired." }, 404);
  }

  if (new Date(grant.expiresAt).getTime() <= Date.now()) {
    try {
      await requireDb(env).prepare("DELETE FROM runtime_grants WHERE grantId = ?").bind(grantId).run();
    } catch {}
    return jsonResponse({ error: "Grant expired." }, 403);
  }

  if (grant.sessionToken !== bearer) {
    return jsonResponse({ error: "Grant does not match this session." }, 403);
  }

  if (grant.username !== session.username) {
    return jsonResponse({ error: "Grant does not match this account." }, 403);
  }

  if (grant.downloadCount >= grant.maxDownloads) {
    return jsonResponse({ error: "Grant download limit reached." }, 403);
  }

  const fileData = await getProductFileBlobBase64(env, grant.productId, grant.fileId);
  if (!fileData) {
    return jsonResponse({ error: "File data empty or missing." }, 404);
  }

  const plain = base64ToBytes(fileData);
  const keyBytes = base64ToBytes(grant.keyB64);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cryptoKey = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, cryptoKey, plain),
  );

  // Wire format: "OB1" || iv(12) || ciphertext+tag
  const out = new Uint8Array(3 + iv.length + encrypted.length);
  out[0] = 0x4f; // O
  out[1] = 0x42; // B
  out[2] = 0x31; // 1
  out.set(iv, 3);
  out.set(encrypted, 3 + iv.length);

  grant.downloadCount += 1;
  try {
    await requireDb(env).prepare(
      "UPDATE runtime_grants SET downloadCount = ? WHERE grantId = ?",
    ).bind(grant.downloadCount, grantId).run();
  } catch (err) {
    console.warn("[serveRuntimeBlob] grant counter update failed:", err);
  }

  await bumpProductFileDownloadCount(env, grant.productId, grant.fileId);

  void logActivity(env, {
    type: "file_download",
    productId: grant.productId,
    username: session.username,
    status: "success",
    details: `Secure blob download file=${grant.fileName} grant=${grantId.slice(0, 8)}`,
  }, request);

  return new Response(out, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(out.byteLength),
      "Cache-Control": "no-store",
      "X-Opela-Blob": "aes-256-gcm",
      ...corsHeaders(),
    },
  });
}

async function saveProducts(env: Env, products: CatalogProduct[]): Promise<void> {
  requireDb(env);
  return dbSaveProducts(env, products);
}

async function deleteProduct(env: Env, productId: string): Promise<void> {
  requireDb(env);
  return dbDeleteProduct(env, productId);
}

async function hashApiKey(rawKey: string): Promise<string> {
  // API keys use the same PBKDF2 helper (unique salt per key).
  return hashPassword(rawKey);
}

function readCustomDuration(
  keyType: LicenseKeyRecord["keyType"],
  body: { customDays?: number; customHours?: number; customAmount?: number; customUnit?: "hours" | "days" },
): { customDays: number | null; customHours: number | null } {
  let customDays = typeof body.customDays === "number" ? body.customDays : null;
  let customHours = typeof body.customHours === "number" ? body.customHours : null;
  if (keyType === "Custom" && typeof body.customAmount === "number" && body.customAmount > 0) {
    if (body.customUnit === "hours") customHours = (customHours || 0) + body.customAmount;
    else customDays = (customDays || 0) + body.customAmount;
  }
  return { customDays, customHours };
}

function durationHoursForKeyType(
  keyType: LicenseKeyRecord["keyType"] | undefined,
  customDays?: number | null,
  customHours?: number | null,
): number | null {
  switch (keyType) {
    case "1Day":
      return 24;
    case "7Days":
      return 7 * 24;
    case "30Days":
      return 30 * 24;
    case "Custom": {
      const hoursFromHours = typeof customHours === "number" && customHours > 0 ? customHours : 0;
      const hoursFromDays = typeof customDays === "number" && customDays > 0 ? customDays * 24 : 0;
      const total = hoursFromHours + hoursFromDays;
      return total > 0 ? total : null;
    }
    case "Lifetime":
    default:
      return null;
  }
}

/** Prefer explicit durationHours, then durationDays, then keyType presets. */
function resolveKeyDurationHours(key: LicenseKeyRecord): number | null {
  if (typeof key.durationHours === "number" && key.durationHours > 0) {
    return key.durationHours;
  }
  if (typeof key.durationDays === "number" && key.durationDays > 0) {
    return key.durationDays * 24;
  }
  return durationHoursForKeyType(key.keyType, key.customDays, key.customHours);
}

/** @deprecated use resolveKeyDurationHours — kept for older call sites */
function resolveKeyDurationDays(key: LicenseKeyRecord): number | null {
  const hours = resolveKeyDurationHours(key);
  return hours == null ? null : hours / 24;
}

function formatDurationHours(hours: number | null | undefined): string {
  if (hours == null || !(hours > 0)) return "Lifetime";
  if (hours < 24) {
    const h = Math.round(hours * 10) / 10;
    return h === 1 ? "1 hour" : `${h} hours`;
  }
  const days = hours / 24;
  if (Number.isInteger(days)) {
    return days === 1 ? "1 day" : `${days} days`;
  }
  return `${Math.round(days * 10) / 10} days`;
}

function formatPlayDuration(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds || 0));
  const hours = Math.floor(s / 3600);
  const minutes = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  if (hours > 0) return `${hours}h ${minutes}m ${secs}s`;
  if (minutes > 0) return `${minutes}m ${secs}s`;
  return `${secs}s`;
}

function remainingMs(expiresAt: string | null | undefined, nowMs = Date.now()): number | null {
  if (isLifetimeExpiry(expiresAt)) return null;
  const ms = Date.parse(String(expiresAt));
  if (Number.isNaN(ms)) return null;
  return Math.max(0, ms - nowMs);
}

function formatRemaining(expiresAt: string | null | undefined, nowMs = Date.now()): string {
  if (isLifetimeExpiry(expiresAt)) return "Lifetime";
  const left = remainingMs(expiresAt, nowMs);
  if (left == null) return "Unknown";
  if (left <= 0) return "Expired";
  return formatPlayDuration(Math.floor(left / 1000));
}

/** Older rows stored "lifetime"; every reader expects "Lifetime". */
function readKeyExpiry(value: unknown): string | null {
  if (!value) return null;
  return String(value).toLowerCase() === "lifetime" ? "Lifetime" : String(value);
}

function isLifetimeExpiry(expiresAt: string | null | undefined): boolean {
  return !expiresAt || expiresAt.toLowerCase() === "lifetime";
}

function isExpiredExpiry(expiresAt: string | null | undefined, nowMs = Date.now()): boolean {
  if (isLifetimeExpiry(expiresAt)) return false;
  const ms = Date.parse(String(expiresAt));
  if (Number.isNaN(ms)) return false;
  return ms <= nowMs;
}

function normalizeEntitlement(raw: unknown): UserEntitlement | null {
  if (typeof raw === "string") {
    const productId = raw.trim();
    if (!productId) return null;
    return { productId, expiresAt: "Lifetime" };
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const item = raw as Record<string, unknown>;
  const productId = typeof item.productId === "string" ? item.productId.trim() : "";
  if (!productId) return null;
  const expiresAt =
    item.expiresAt == null
      ? "Lifetime"
      : typeof item.expiresAt === "string"
        ? item.expiresAt
        : "Lifetime";
  return {
    productId,
    expiresAt,
    activatedAt: typeof item.activatedAt === "string" ? item.activatedAt : undefined,
    licenseKey: typeof item.licenseKey === "string" ? item.licenseKey : null,
  };
}

function normalizeEntitlements(raw: unknown): UserEntitlement[] {
  if (!Array.isArray(raw)) return [];
  const byProduct = new Map<string, UserEntitlement>();
  for (const entry of raw) {
    const normalized = normalizeEntitlement(entry);
    if (!normalized) continue;
    byProduct.set(normalized.productId, normalized);
  }
  return Array.from(byProduct.values());
}

function entitlementProductIds(raw: unknown): string[] {
  return normalizeEntitlements(raw).map((e) => e.productId);
}

async function saveUserRecord(env: Env, user: UserRecord): Promise<void> {
  if (env.DB) {
    try {
      await env.DB.prepare(`
        INSERT INTO users (
          username, userRef, passwordHash, role, status, isGuest,
          boundHwid, boundIp, boundDeviceId, activeSessionToken,
          lastLoginAt, lastHeartbeatAt, totalPlaySeconds, playSessionStartedAt,
          ownerId, createdAt, dataJson
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
          userRef = excluded.userRef,
          passwordHash = excluded.passwordHash,
          role = excluded.role,
          status = excluded.status,
          isGuest = excluded.isGuest,
          boundHwid = excluded.boundHwid,
          boundIp = excluded.boundIp,
          boundDeviceId = excluded.boundDeviceId,
          activeSessionToken = excluded.activeSessionToken,
          lastLoginAt = excluded.lastLoginAt,
          lastHeartbeatAt = excluded.lastHeartbeatAt,
          totalPlaySeconds = excluded.totalPlaySeconds,
          playSessionStartedAt = excluded.playSessionStartedAt,
          ownerId = COALESCE(excluded.ownerId, users.ownerId),
          dataJson = excluded.dataJson
      `).bind(
        user.username,
        user.userRef || `user:${user.username}`,
        user.passwordHash,
        user.role || "User",
        user.status || "active",
        user.isGuest ? 1 : 0,
        user.boundHwid || null,
        user.boundIp || null,
        user.boundDeviceId || null,
        user.activeSessionToken || null,
        user.lastLoginAt || null,
        user.lastHeartbeatAt || null,
        user.totalPlaySeconds || 0,
        user.playSessionStartedAt || null,
        user.ownerId || null,
        user.createdAt || new Date().toISOString(),
        JSON.stringify(user),
      ).run();
    } catch (err) {
      console.warn("[saveUserRecord D1 error]", err);
    }
  }

  try {
    const key = `user:${user.username.toLowerCase()}`;
    await env.USERS_KV.put(key, JSON.stringify(user));
  } catch {}
  await addUserToIndex(env, user.username);
}

async function compensatePausedProductKeys(
  env: Env,
  productId: string,
  productSlug: string,
  durationMs: number,
  pausedAtMs: number,
): Promise<{ keysUpdated: number; usersUpdated: number }> {
  if (durationMs <= 0) return { keysUpdated: 0, usersUpdated: 0 };
  let keysUpdated = 0;
  let usersUpdated = 0;

  const matchesProduct = (id?: string | null) => {
    if (!id) return false;
    return id === productId || id === productSlug;
  };

  // 1. License keys
  for (const rec of await listAllLicenseKeys(env)) {
    try {
      if (!matchesProduct(rec.productId)) continue;
      if (isLifetimeExpiry(rec.expiresAt) || !rec.expiresAt) continue;

      const expMs = Date.parse(rec.expiresAt);
      if (Number.isNaN(expMs)) continue;

      if (rec.status === "active" || (rec.status === "expired" && expMs >= pausedAtMs)) {
        rec.expiresAt = new Date(expMs + durationMs).toISOString();
        if (rec.status === "expired") {
          rec.status = "active";
        }
        await saveLicenseKey(env, rec);
        keysUpdated++;
      }
    } catch (e) {
      console.error(`Failed to compensate license key ${rec.key.slice(0, 10)}:`, e);
    }
  }

  // 2. User entitlements
  for (const user of await listAllUsers(env)) {
    try {
      let userMutated = false;
      const ents = normalizeEntitlements(user.entitlements);
      for (const ent of ents) {
        if (matchesProduct(ent.productId)) {
          if (!isLifetimeExpiry(ent.expiresAt) && ent.expiresAt) {
            const expMs = Date.parse(ent.expiresAt);
            if (!Number.isNaN(expMs)) {
              ent.expiresAt = new Date(expMs + durationMs).toISOString();
              userMutated = true;
            }
          }
        }
      }
      if (userMutated) {
        user.entitlements = ents;
        await saveUserRecord(env, user);
        usersUpdated++;
      }
    } catch (e) {
      console.error(`Failed to compensate user ${user.username}:`, e);
    }
  }

  return { keysUpdated, usersUpdated };
}

/** Drop expired product access and persist if anything changed (skips paused products). */
async function syncActiveEntitlements(
  env: Env,
  user: UserRecord,
): Promise<UserEntitlement[]> {
  const all = normalizeEntitlements(user.entitlements);
  const active: UserEntitlement[] = [];
  let mutated = false;

  const products = await getProducts(env);
  const pausedProductIds = new Set<string>();
  for (const p of products) {
    if (p.isPaused) {
      pausedProductIds.add(p.id);
      if (p.slug) pausedProductIds.add(p.slug);
    }
  }

  for (const entry of all) {
    const isPaused = pausedProductIds.has(entry.productId);
    if (!isPaused && isExpiredExpiry(entry.expiresAt)) {
      mutated = true;
      continue;
    }
    active.push(entry);
  }

  if (mutated || JSON.stringify(user.entitlements) !== JSON.stringify(active)) {
    user.entitlements = active;
    try {
      await saveUserRecord(env, user);
    } catch {}
  }

  return active;
}

function asUserRecord(value: unknown): UserRecord | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const raw = value as Record<string, unknown>;
  const username = typeof raw.username === "string" ? raw.username.trim() : "";
  if (!username) return null;
  return {
    username,
    userRef: typeof raw.userRef === "string" && raw.userRef.trim() ? raw.userRef.trim() : `user:${username}`,
    passwordHash: typeof raw.passwordHash === "string" ? raw.passwordHash : "",
    role: typeof raw.role === "string" ? raw.role : "User",
    status: typeof raw.status === "string" ? raw.status : "active",
    entitlements: normalizeEntitlements(raw.entitlements),
    isGuest: Boolean(raw.isGuest),
    createdAt: typeof raw.createdAt === "string" ? raw.createdAt : undefined,
    lastLoginAt: typeof raw.lastLoginAt === "string" ? raw.lastLoginAt : null,
    boundHwid: typeof raw.boundHwid === "string" ? raw.boundHwid : null,
    boundIp: typeof raw.boundIp === "string" ? raw.boundIp : null,
    boundDeviceId: typeof raw.boundDeviceId === "string" ? raw.boundDeviceId : null,
    activeSessionToken: typeof raw.activeSessionToken === "string" ? raw.activeSessionToken : null,
    lastHeartbeatAt: typeof raw.lastHeartbeatAt === "string" ? raw.lastHeartbeatAt : null,
    totalPlaySeconds: typeof raw.totalPlaySeconds === "number" && Number.isFinite(raw.totalPlaySeconds)
      ? Math.max(0, Math.floor(raw.totalPlaySeconds))
      : 0,
    playSessionStartedAt: typeof raw.playSessionStartedAt === "string" ? raw.playSessionStartedAt : null,
    ownerId: typeof raw.ownerId === "string" ? raw.ownerId : null,
  };
}

function readDeviceArgs(args: Record<string, unknown>): { hwid: string; deviceId: string } {
  const hwid = typeof args.hwid === "string" ? args.hwid.trim() : "";
  const deviceId = typeof args.deviceId === "string" ? args.deviceId.trim() : "";
  return { hwid, deviceId };
}

/** deviceHwid holds a comma-separated list for multi-device keys. */
function isDeviceBound(deviceHwid: string | null | undefined, hwid: string): boolean {
  return (deviceHwid || "").split(",").some((d) => d.trim() === hwid);
}

function assertNotBanned(user: UserRecord): void {
  if (user.status === "suspended" || user.status === "banned" || user.status === "deactivated") {
    throw new Error("ACCOUNT_BANNED: Your account has been suspended. Contact support.");
  }
}

function bindOrValidateDevice(user: UserRecord, hwid: string, deviceId: string, ip: string): void {
  if (!hwid || !deviceId) {
    throw new Error("DEVICE_MISMATCH: Missing device identity. Please try again.");
  }

  // First successful login binds this account forever (until admin reset).
  if (!user.boundHwid && !user.boundDeviceId) {
    user.boundHwid = hwid;
    user.boundDeviceId = deviceId;
    user.boundIp = ip || null;
    return;
  }

  if (user.boundHwid && user.boundHwid !== hwid) {
    throw new Error(
      "DEVICE_MISMATCH: Login blocked — this account is locked to another PC (HWID). Ask an admin to reset HWID/IP.",
    );
  }
  if (user.boundDeviceId && user.boundDeviceId !== deviceId) {
    throw new Error(
      "DEVICE_MISMATCH: Login blocked — this account is locked to another device. Ask an admin to reset HWID/IP.",
    );
  }

  // Update IP tracking for auditing, but never lock or kick legitimate users
  // whose dynamic ISP IP or IPv6 privacy address rotates.
  if (ip) {
    user.boundIp ??= ip;
  }
}

async function setActiveSessionToken(user: UserRecord, newToken: string): Promise<void> {
  // Track latest token for admin visibility only — never kick other sessions.
  user.activeSessionToken = newToken;
}

async function resetLicenseKeyRecord(env: Env, key: string): Promise<LicenseKeyRecord | null> {
  const clean = key.trim().toUpperCase();
  const record = await getLicenseKey(env, clean);
  if (!record) return null;

  if (record.usedBy && record.productId) {
    const user = await loadUserByKey(env, `user:${record.usedBy.toLowerCase()}`);
    if (user) {
      user.entitlements = normalizeEntitlements(user.entitlements).filter(
        (entry) => entry.productId !== record.productId || entry.licenseKey !== clean,
      );
      await saveUserRecord(env, user);
    }
  }

  record.status = "unused";
  record.usedBy = null;
  record.deviceHwid = null;
  record.boundIp = null;
  record.lastIp = null;
  record.activatedAt = null;
  record.expiresAt = null;
  record.usedCount = 0;
  record.lastUsedAt = null;
  await saveLicenseKey(env, record);
  return record;
}

/** Some stored user rows had quotes rewritten as backslashes and cannot be JSON.parsed. */
function parseStoredValue(raw: string): { value: unknown; repaired: boolean } | null {
  try {
    return { value: JSON.parse(raw), repaired: false };
  } catch {
    try {
      const parsed = JSON.parse(raw.replace(/\\/g, '"'));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
      const trimmed: Record<string, unknown> = {};
      for (const [key, item] of Object.entries(parsed as Record<string, unknown>)) {
        trimmed[key.trim()] = item;
      }
      return { value: trimmed, repaired: true };
    } catch {
      return null;
    }
  }
}

async function loadUserByKey(env: Env, key: string): Promise<UserRecord | null> {
  const rawUsername = key.replace(/^user:/, "").toLowerCase();
  if (env.DB) {
    try {
      const row = await env.DB.prepare("SELECT * FROM users WHERE LOWER(username) = LOWER(?)").bind(rawUsername).first<Record<string, unknown>>();
      if (row) {
        let entitlements: Array<string | UserEntitlement> = [];
        if (typeof row.dataJson === "string") {
          try {
            const parsed = JSON.parse(row.dataJson);
            if (Array.isArray(parsed.entitlements)) entitlements = parsed.entitlements;
          } catch {}
        }
        return {
          username: String(row.username),
          userRef: String(row.userRef || `user:${row.username}`),
          passwordHash: String(row.passwordHash || ""),
          role: String(row.role || "User"),
          status: String(row.status || "active"),
          entitlements: normalizeEntitlements(entitlements),
          isGuest: Boolean(row.isGuest),
          boundHwid: row.boundHwid ? String(row.boundHwid) : null,
          boundIp: row.boundIp ? String(row.boundIp) : null,
          boundDeviceId: row.boundDeviceId ? String(row.boundDeviceId) : null,
          activeSessionToken: row.activeSessionToken ? String(row.activeSessionToken) : null,
          lastLoginAt: row.lastLoginAt ? String(row.lastLoginAt) : null,
          lastHeartbeatAt: row.lastHeartbeatAt ? String(row.lastHeartbeatAt) : null,
          totalPlaySeconds: Number(row.totalPlaySeconds) || 0,
          playSessionStartedAt: row.playSessionStartedAt ? String(row.playSessionStartedAt) : null,
          ownerId: row.ownerId ? String(row.ownerId) : null,
          createdAt: String(row.createdAt || new Date().toISOString()),
        };
      }
    } catch (err) {
      console.warn("[loadUserByKey D1 error]", err);
    }
  }

  const raw = await env.USERS_KV.get(key, "text");
  if (!raw) return null;
  const parsed = parseStoredValue(raw);
  const record = parsed ? asUserRecord(parsed.value) : null;
  if (!record) return null;
  if (parsed?.repaired) {
    try {
      await env.USERS_KV.put(key, JSON.stringify(record));
    } catch {}
  }
  return record;
}

async function listAllUsers(env: Env, ownerId?: string | null): Promise<UserRecord[]> {
  if (env.DB) {
    try {
      let query = "SELECT * FROM users";
      const params: unknown[] = [];
      if (ownerId) {
        query += " WHERE ownerId = ?";
        params.push(ownerId);
      }
      query += " ORDER BY createdAt DESC";
      const stmt = env.DB.prepare(query);
      const { results } = params.length > 0
        ? await stmt.bind(...params).all<Record<string, unknown>>()
        : await stmt.all<Record<string, unknown>>();
      if (results && results.length > 0) {
        return results.map((row) => {
          let entitlements: Array<string | UserEntitlement> = [];
          if (typeof row.dataJson === "string") {
            try {
              const parsed = JSON.parse(row.dataJson);
              if (Array.isArray(parsed.entitlements)) entitlements = parsed.entitlements;
            } catch {}
          }
          return {
            username: String(row.username),
            userRef: String(row.userRef || `user:${row.username}`),
            passwordHash: String(row.passwordHash || ""),
            role: String(row.role || "User"),
            status: String(row.status || "active"),
            entitlements: normalizeEntitlements(entitlements),
            isGuest: Boolean(row.isGuest),
            boundHwid: row.boundHwid ? String(row.boundHwid) : null,
            boundIp: row.boundIp ? String(row.boundIp) : null,
            boundDeviceId: row.boundDeviceId ? String(row.boundDeviceId) : null,
            activeSessionToken: row.activeSessionToken ? String(row.activeSessionToken) : null,
            lastLoginAt: row.lastLoginAt ? String(row.lastLoginAt) : null,
            lastHeartbeatAt: row.lastHeartbeatAt ? String(row.lastHeartbeatAt) : null,
            totalPlaySeconds: Number(row.totalPlaySeconds) || 0,
            playSessionStartedAt: row.playSessionStartedAt ? String(row.playSessionStartedAt) : null,
            createdAt: String(row.createdAt || new Date().toISOString()),
            ownerId: row.ownerId ? String(row.ownerId) : null,
          };
        });
      }
    } catch (err) {
      console.warn("[listAllUsers D1 error]", err);
    }
  }

  const userNames = await getIndexedUsers(env);
  const seen = new Set<string>();
  const users: UserRecord[] = [];
  for (const uName of userNames) {
    try {
      const record = await loadUserByKey(env, `user:${uName.toLowerCase()}`);
      if (!record) continue;
      if (ownerId && (record as any).ownerId !== ownerId) continue;
      const id = record.username.toLowerCase();
      if (seen.has(id)) continue;
      seen.add(id);
      users.push(record);
    } catch {}
  }
  return users;
}

async function deleteUserRecord(env: Env, username: string): Promise<void> {
  const clean = username.trim();
  if (env.DB) {
    try {
      await env.DB.prepare("DELETE FROM users WHERE LOWER(username) = LOWER(?)").bind(clean).run();
    } catch (err) {
      console.warn("[deleteUserRecord D1 error]", err);
    }
  }
  try {
    await env.USERS_KV.delete(`user:${clean.toLowerCase()}`);
    await env.USERS_KV.delete(`user:${clean}`);
  } catch {}
  await removeUserFromIndex(env, clean);
}

function publicUser(record: UserRecord): Omit<UserRecord, "passwordHash"> {
  const { passwordHash: _omit, ...safe } = record;
  return safe;
}

function adminPassword(env: Env): string {
  const pwd = env.ADMIN_PASSWORD?.trim();
  if (!pwd) {
    throw new Error("ADMIN_PASSWORD environment variable is not set.");
  }
  return pwd;
}

function adminToken(env: Env): string {
  const token = env.ADMIN_TOKEN?.trim();
  if (!token) {
    throw new Error("ADMIN_TOKEN environment variable is not set.");
  }
  return token;
}

function readBearerToken(request: Request): string {
  const auth = request.headers.get("Authorization") || "";
  return auth.startsWith("Bearer ") ? auth.slice(7).trim() : auth.trim();
}

async function lookupApiKeyRecord(
  env: Env,
  rawApiKey: string,
): Promise<{ id: string; name: string; username: string; role?: string; ownerId?: string | null; status: string } | null> {
  // Prefer prefix index (works for PBKDF2-hashed keys).
  const prefix = rawApiKey.slice(0, 16);
  try {
    const byPrefix = await env.CATALOG_KV.get(`api_key_prefix:${prefix}`, "json") as {
      id: string;
      name: string;
      username: string;
      role?: string;
      ownerId?: string | null;
      status: string;
      keyHash?: string;
    } | null;
    if (byPrefix?.keyHash) {
      const check = await verifyPassword(rawApiKey, byPrefix.keyHash);
      if (check.ok && byPrefix.status === "active") {
        return byPrefix;
      }
    }
  } catch {}

  // Legacy unsalted SHA-256 lookup (pre-migration keys).
  try {
    const enc = new TextEncoder().encode(rawApiKey);
    const buf = await crypto.subtle.digest("SHA-256", enc);
    const legacyHash = Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
    const legacy = await env.CATALOG_KV.get(`api_key_hash:${legacyHash}`, "json") as {
      id: string;
      name: string;
      username: string;
      role?: string;
      ownerId?: string | null;
      status: string;
    } | null;
    if (legacy && legacy.status === "active") return legacy;
  } catch {}

  if (env.DB) {
    try {
      await ensureD1ProductColumns(env);
      const { results } = await env.DB.prepare(
        "SELECT id, name, username, role, ownerId, status, keyHash, keyPrefix FROM api_keys WHERE status = 'active' AND keyPrefix = ?",
      ).bind(prefix).all<Record<string, unknown>>();
      for (const row of results || []) {
        const keyHash = String(row.keyHash || "");
        const check = await verifyPassword(rawApiKey, keyHash);
        if (!check.ok) {
          // Legacy SHA-256 stored in D1
          const enc = new TextEncoder().encode(rawApiKey);
          const buf = await crypto.subtle.digest("SHA-256", enc);
          const legacyHash = Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
          if (keyHash !== legacyHash) continue;
        }
        return {
          id: String(row.id),
          name: String(row.name),
          username: String(row.username),
          role: String(row.role || "Developer"),
          ownerId: row.ownerId ? String(row.ownerId) : null,
          status: String(row.status || "active"),
        };
      }
    } catch (err) {
      console.warn("[api_keys d1 auth error]", err);
    }
  }
  return null;
}

/** Current role and tenant of the account a panel session was issued to. */
async function resolvePanelAccount(
  env: Env,
  userRef: string,
): Promise<{ username: string; role: string; ownerId: string | null } | null> {
  const sep = userRef.indexOf(":");
  const type = userRef.slice(0, sep);
  const name = userRef.slice(sep + 1).toLowerCase();
  if (sep < 0 || !name) return null;

  if (type === "seller") {
    const seller = await requireDb(env).prepare("SELECT * FROM sellers WHERE LOWER(username) = ?")
      .bind(name).first<Record<string, unknown>>();
    if (!seller || String(seller.status || "active") !== "active") return null;
    return {
      username: String(seller.username),
      role: String(seller.role || "Developer"),
      ownerId: seller.ownerId ? String(seller.ownerId) : null,
    };
  }
  if (type === "reseller") {
    const reseller = (await getResellers(env)).find((r) => r.username.toLowerCase() === name);
    return reseller ? { username: reseller.username, role: "Reseller", ownerId: reseller.ownerId || null } : null;
  }
  if (type === "user") {
    const user = await loadUserByKey(env, `user:${name}`);
    if (!user || (user.status && user.status !== "active")) return null;
    return { username: user.username, role: user.role || "User", ownerId: user.ownerId || null };
  }
  return null;
}

/** Non-admins may only address products, keys, users and bans that belong to their tenant. */
async function canAccessResource(env: Env, authCtx: AuthContext, path: string): Promise<boolean> {
  if (isSuperAdmin(authCtx)) return true;
  const ref = resourceForPath(path);
  if (!ref) return true;

  if (ref.kind === "product") return Boolean(await findProductForAuth(env, authCtx, ref.id));
  if (ref.kind === "blacklist") {
    return (await getBlacklists(env, authCtx.ownerId)).some((b) => b.id === ref.id);
  }
  // Tenant "users" are license keys; platform accounts are Super Admin only.
  const record = await getLicenseKey(env, ref.id);
  if (!record) return false;
  return (await getTenantProductIds(env, authCtx) || []).includes(record.productId);
}

async function isSellerSuspended(env: Env, username: string): Promise<boolean> {
  const seller = await requireDb(env).prepare("SELECT status FROM sellers WHERE LOWER(username) = LOWER(?)")
    .bind(username).first<{ status: string | null }>();
  return Boolean(seller) && (seller!.status || "active") !== "active";
}

async function getAuthContext(request: Request, env: Env): Promise<AuthContext> {
  const token = readBearerToken(request);
  const apiKey = request.headers.get("x-api-key") || "";
  const expected = adminToken(env);

  // Machine automation may still use ADMIN_TOKEN via x-api-key only (never returned to browsers).
  if (apiKey === expected) {
    return { isAuthed: true, username: "Admin", role: "Super Admin", ownerId: null };
  }

  // Developer API Key authentication (opela_live_...)
  const rawApiKey = (token && token.startsWith("opela_live_"))
    ? token
    : (apiKey && apiKey.startsWith("opela_live_"))
      ? apiKey
      : "";

  if (rawApiKey) {
    try {
      const keyRecord = await lookupApiKeyRecord(env, rawApiKey);
      if (keyRecord && keyRecord.status === "active" && !(await isSellerSuspended(env, keyRecord.username))) {
        if (env.DB) {
          env.DB.prepare("UPDATE api_keys SET lastUsedAt = ? WHERE id = ?")
            .bind(new Date().toISOString(), keyRecord.id)
            .run()
            .catch(() => {});
        }
        return {
          isAuthed: true,
          username: keyRecord.username,
          role: keyRecord.role || "Developer",
          ownerId: keyRecord.ownerId || null,
        };
      }
    } catch (err) {
      console.warn("[api_keys auth error]", err);
    }
  }

  if (token) {
    const session = await getSessionRecord(env, token) as {
      userRef?: string;
      username?: string;
      role?: string;
      ownerId?: string | null;
      kind?: string;
    } | null;
    if (session && session.username) {
      if (session.kind === "admin") {
        return { isAuthed: true, username: session.username, role: "Super Admin", ownerId: null };
      }
      if (session.kind === "panel") {
        const account = await resolvePanelAccount(env, session.userRef || "");
        if (account) return { isAuthed: true, ...account };
      }
      // Client (license / loader) sessions never grant panel access.
    }
  }

  return { isAuthed: false, username: "Anonymous", role: "None", ownerId: null };
}

/** Only C++ has a real client. Placeholder code that always "succeeds" would be an open door. */
function unsupportedSdkNote(language: string, comment: string): string {
  return [
    `There is no official ${language} client yet.`,
    "License checks must run over ONP: X25519 handshake, pinned Ed25519 host key, then",
    "encrypted Init, License and Heartbeat calls. Plain JSON over the WebSocket is rejected.",
    "Use the C++ SDK, or call its C ABI (include/onp/onp.h) from your language.",
  ].map((line) => `${comment} ${line}`).join("\n");
}

function freezeStateKey(authCtx: AuthContext, target: string): string {
  if (target !== "*") return `freeze_state:${target}`;
  return isSuperAdmin(authCtx) ? "freeze_state:*" : `freeze_state:owner:${authCtx.ownerId}`;
}

async function findProductForAuth(
  env: Env,
  authCtx: AuthContext,
  productIdOrSlug: string,
): Promise<CatalogProduct | null> {
  const products = await getProducts(env, isSuperAdmin(authCtx) ? null : authCtx.ownerId);
  return products.find((item) => item.id === productIdOrSlug || item.slug === productIdOrSlug) || null;
}

/** Tenant scope for sessions / activity: Super Admin sees all; others only their products. */
async function getTenantProductIds(env: Env, authCtx: AuthContext): Promise<string[] | null> {
  if (isSuperAdmin(authCtx)) return null;
  if (!authCtx.ownerId) return [];
  const products = await getProducts(env, authCtx.ownerId);
  return products.flatMap((p) => [p.id, p.slug].filter(Boolean) as string[]);
}

function buildTenantSessionWhere(productIds: string[] | null): { sql: string; params: unknown[] } {
  // null → no tenant filter (Super Admin)
  if (productIds === null) return { sql: "1=1", params: [] };
  if (productIds.length === 0) return { sql: "0=1", params: [] };
  const placeholders = productIds.map(() => "?").join(",");
  return {
    sql: `(
      productId IN (${placeholders})
      OR key IN (
        SELECT k.key FROM license_keys k
        WHERE k.productId IN (${placeholders})
      )
    )`,
    params: [...productIds, ...productIds],
  };
}

/** Any signed-in loader user (not limited to admin roles). */
async function resolveLoaderUserSession(
  request: Request,
  env: Env,
): Promise<{ username: string; user?: UserRecord; keyRecord?: LicenseKeyRecord } | null> {
  const token = readBearerToken(request);
  if (!token || token === adminToken(env)) return null;

  const session = await getSessionRecord(env, token) as {
    userRef?: string;
    username?: string;
    productId?: string;
  } | null;
  if (!session?.username) return null;

  if (session.userRef?.startsWith("key:")) {
    const rawKey = session.userRef.replace(/^key:/, "");
    const keyRecord = await getLicenseKey(env, rawKey);
    if (!keyRecord) return null;
    if (keyRecord.status === "revoked" || keyRecord.status === "suspended") return null;
    if (keyRecord.expiresAt && !isLifetimeExpiry(keyRecord.expiresAt) && isExpiredExpiry(keyRecord.expiresAt)) return null;
    return { username: rawKey, keyRecord };
  }

  const user = await loadUserByKey(env, `user:${session.username.toLowerCase()}`);
  if (!user) return null;
  if (user.status === "suspended" || user.status === "banned" || user.status === "deactivated") {
    return null;
  }
  return { username: session.username, user };
}

async function serveProductFileDownload(
  request: Request,
  env: Env,
  productId: string,
  fileNameRaw: string,
): Promise<Response> {
  if (!hasClientHeader(request)) {
    return jsonResponse({ error: "Loader client required." }, 403);
  }

  const productIdSafe = decodeURIComponent(productId).trim();
  const fileName = decodeURIComponent(fileNameRaw).trim();
  if (!productIdSafe || !fileName) {
    return jsonResponse({ error: "productId and fileName are required." }, 400);
  }

  const session = await resolveLoaderUserSession(request, env);
  if (!session) {
    return jsonResponse({ error: "Not authenticated." }, 401);
  }

  const products = await getProducts(env);
  const catalogProduct = products.find((p) => p.id === productIdSafe || p.slug === productIdSafe);
  if (!catalogProduct) {
    return jsonResponse({ error: "Product not found." }, 404);
  }
  if (catalogProduct.features?.customFiles === false) {
    return jsonResponse({ error: "Custom files are disabled for this product." }, 403);
  }

  if (session.keyRecord) {
    const k = session.keyRecord;
    if (k.productId && k.productId !== "*" && k.productId !== productIdSafe && k.productId !== catalogProduct.id) {
      return jsonResponse({ error: "Product is not entitled." }, 403);
    }
  } else if (session.user) {
    const active = await syncActiveEntitlements(env, session.user);
    const entitled = active.some((entry) => entry.productId === productIdSafe || entry.productId === catalogProduct.id);
    if (!entitled) {
      return jsonResponse({ error: "Product is not entitled." }, 403);
    }
  }

  let meta = await findProductFileByName(env, productIdSafe, fileName);
  if (!meta) {
    return jsonResponse({ error: "File not found." }, 404);
  }

  const fileData = await getProductFileBlobBase64(env, productIdSafe, meta.fileId);
  if (!fileData) {
    return jsonResponse({ error: "File data empty or missing." }, 404);
  }

  const bin = base64ToBytes(fileData);
  await bumpProductFileDownloadCount(env, productIdSafe, meta.fileId);
  void logActivity(env, {
    type: "file_download",
    productId: productIdSafe,
    username: session.username,
    status: "success",
    details: `HTTP download ${meta.fileName}`,
  }, request);

  return new Response(bin, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Disposition": `attachment; filename="${meta.fileName.replace(/"/g, "")}"`,
      "Content-Length": String(bin.byteLength),
      "Cache-Control": "no-store",
      ...corsHeaders(),
    },
  });
}

function hostRole(hostname: string): HostRole {
  const host = hostname.toLowerCase();
  // Dedicated gateway-only hosts (legacy aliases still honored).
  if (host === `gateway.${PANEL_HOST}`) {
    return "gateway";
  }
  if (host === PANEL_HOST) {
    return "panel";
  }
  return "legacy";
}

function isBrowserLike(request: Request): boolean {
  const mode = (request.headers.get("Sec-Fetch-Mode") || "").toLowerCase();
  const dest = (request.headers.get("Sec-Fetch-Dest") || "").toLowerCase();
  if (mode === "navigate" || dest === "document") return true;

  const accept = (request.headers.get("Accept") || "").toLowerCase();
  if (!accept) return false;
  const htmlIdx = accept.indexOf("text/html");
  if (htmlIdx < 0) return false;
  const jsonIdx = accept.indexOf("application/json");
  if (jsonIdx < 0) return true;
  return htmlIdx < jsonIdx;
}

function hasClientHeader(request: Request): boolean {
  const opela = request.headers.get("X-Opela-Client")?.toLowerCase();
  const valid = ["opela-loader", "opela-client", "opela-sdk"];
  return Boolean(opela && valid.includes(opela));
}

function corsHeaders(request?: Request): Record<string, string> {
  return securityCorsHeaders(request);
}

function jsonResponse(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders(),
      ...extraHeaders,
    },
  });
}

/** @returns positive if a > b, 0 if equal, negative if a < b */
function compareSemver(a: string, b: string): number {
  const parse = (v: string) =>
    v
      .replace(/^v/i, "")
      .split(".")
      .map((part) => {
        const n = parseInt(part.replace(/[^0-9].*$/, ""), 10);
        return Number.isFinite(n) ? n : 0;
      });
  const aa = parse(a);
  const bb = parse(b);
  const len = Math.max(aa.length, bb.length);
  for (let i = 0; i < len; i++) {
    const diff = (aa[i] ?? 0) - (bb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function gatewayForbidden(): Response {
  return new Response(
    JSON.stringify({
      error: "Forbidden",
      message: "Gateway host is restricted to authorized client traffic.",
      code: "CLIENT_REQUIRED",
    }),
    {
      status: 403,
      headers: { "Content-Type": "application/json", ...corsHeaders() },
    },
  );
}

function gatewayNotFound(): Response {
  return new Response(
    JSON.stringify({
      error: "Not Found",
      message: "Endpoint not available on this gateway.",
    }),
    {
      status: 404,
      headers: { "Content-Type": "application/json", ...corsHeaders() },
    },
  );
}

// ---------------------------------------------------------------------------
// Activity Logging Helper
// ---------------------------------------------------------------------------

async function logActivity(
  env: Env,
  entry: Omit<ActivityLog, "id" | "timestamp">,
  request?: Request,
): Promise<void> {
  const id = crypto.randomUUID();
  const timestamp = new Date().toISOString();
  const log: ActivityLog = {
    id,
    timestamp,
    ip: request ? request.headers.get("CF-Connecting-IP") || request.headers.get("x-real-ip") : null,
    userAgent: request ? request.headers.get("User-Agent") : null,
    ...entry,
  };

  if (env.DB) {
    try {
      await env.DB.prepare(`
        INSERT INTO activity_logs (id, type, username, productId, status, details, ip, userAgent, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        log.id,
        log.type,
        log.username || null,
        log.productId || null,
        log.status,
        log.details,
        log.ip || null,
        log.userAgent || null,
        log.timestamp
      ).run();
    } catch (err) {
      console.warn("[logActivity D1 error]", err);
    }
  }

  try {
    await env.CATALOG_KV.put(`activity:${timestamp}_${id}`, JSON.stringify(log), { expirationTtl: 30 * 86400 });
    let recent = await env.CATALOG_KV.get("activity_recent", "json") as ActivityLog[] | null;
    if (!Array.isArray(recent)) recent = [];
    recent.unshift(log);
    if (recent.length > 100) recent = recent.slice(0, 100);
    await env.CATALOG_KV.put("activity_recent", JSON.stringify(recent));
  } catch {}
}

// ---------------------------------------------------------------------------
// WebSocket ONP Gateway Handler
// ---------------------------------------------------------------------------

async function handleWebSocket(request: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
  const upgrade = request.headers.get("Upgrade");
  if (!upgrade || upgrade.toLowerCase() !== "websocket") {
    return new Response("Expected WebSocket upgrade", { status: 426 });
  }

  // Client header is a soft gate (spoofable). Real auth is ONP crypto + session/license RPCs.
  if (!hasClientHeader(request)) {
    return new Response("Forbidden client", { status: 403 });
  }

  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);

  let onpSession: OnpServerSession;
  try {
    onpSession = new OnpServerSession(env.ONP_HOST_PRIVATE_KEY);
  } catch (err) {
    console.error("[ONP] missing host private key", err);
    return new Response("Gateway misconfigured", { status: 503 });
  }
  let sessionToken: string | null = null;
  let sessionUserRef: string | null = null;
  const clientIp = request.headers.get("CF-Connecting-IP")
    || request.headers.get("x-real-ip")
    || request.headers.get("x-forwarded-for")?.split(",")[0]?.trim()
    || "";

  server.accept();

  server.addEventListener("message", (event) => {
    void (async () => {
      if (ctx) activeExecutionCtx = ctx;
      let rawBuf: Uint8Array;
      if (event.data instanceof ArrayBuffer) {
        rawBuf = new Uint8Array(event.data);
      } else if (event.data instanceof Uint8Array) {
        rawBuf = event.data;
      } else if (typeof event.data === "string") {
        const bin = atob(event.data);
        rawBuf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) rawBuf[i] = bin.charCodeAt(i);
      } else if (event.data && typeof (event.data as Blob).arrayBuffer === "function") {
        const ab = await (event.data as Blob).arrayBuffer();
        rawBuf = new Uint8Array(ab);
      } else {
        server.close(1008, "Invalid frame type");
        return;
      }

      if (!onpSession.isEstablished) {
        try {
          if (clientIp) {
            const hsLimit = await enforceHttpRateLimit(env.SESSIONS_KV, `onp-hs:${clientIp}`, 20);
            if (hsLimit.limited) {
              server.close(1008, "Handshake rate limited");
              return;
            }
          }
          const ackFrame = onpSession.processHandshakeSyn(rawBuf);
          server.send(ackFrame.buffer as ArrayBuffer);
        } catch (err) {
          console.error("ONP Handshake SYN failed:", err);
          server.close(1008, "ONP Handshake Failed");
        }
        return;
      }

      let reqId = "";
      try {
        const { opcode, data } = onpSession.decrypt(rawBuf);

        if (opcode === LogicalOpcode.SYS_PING) {
          const reply = onpSession.encrypt(LogicalOpcode.SYS_PONG, new Uint8Array(0));
          server.send(reply.buffer as ArrayBuffer);
          return;
        }

        if (opcode === LogicalOpcode.SYS_DISCONNECT) {
          onpSession.destroy();
          server.close(1000, "Clean Disconnect");
          return;
        }

        const text = new TextDecoder().decode(data);
        const msg = JSON.parse(text) as {
          id: string;
          method: string;
          args?: Record<string, unknown>;
        };
        reqId = msg.id ?? "";

        // Rate limiting: 30 requests per minute per IP for ONP RPCs
        if (clientIp) {
          const minWindow = Math.floor(Date.now() / 60000);
          const rpcRateKey = `rate:onp:${clientIp}:${minWindow}`;
          try {
            const curCount = Number((await env.SESSIONS_KV.get(rpcRateKey)) || "0");
            if (curCount >= 30) {
              const errorPayload = new TextEncoder().encode(
                JSON.stringify({ id: reqId, ok: false, error: { message: "RATE_LIMIT_EXCEEDED: RPC request threshold exceeded (30 req/min)." } })
              );
              const errorFrame = onpSession.encrypt(LogicalOpcode.RPC_REPLY, errorPayload);
              server.send(errorFrame.buffer as ArrayBuffer);
              return;
            }
            await env.SESSIONS_KV.put(rpcRateKey, String(curCount + 1), { expirationTtl: 120 });
          } catch {}
        }

        const result = await dispatchRpc(msg.method, msg.args ?? {}, env, {
          get sessionToken() { return sessionToken; },
          get sessionUserRef() { return sessionUserRef; },
          setSession(token: string, userRef: string) {
            sessionToken = token;
            sessionUserRef = userRef;
          },
          clearSession() {
            sessionToken = null;
            sessionUserRef = null;
          },
        }, clientIp);

        const replyPayload = new TextEncoder().encode(JSON.stringify({ id: reqId, ok: true, data: result }));
        const replyFrame = onpSession.encrypt(LogicalOpcode.RPC_REPLY, replyPayload);
        server.send(replyFrame.buffer as ArrayBuffer);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        try {
          const errorPayload = new TextEncoder().encode(JSON.stringify({ id: reqId, ok: false, error: { message } }));
          const errorFrame = onpSession.encrypt(LogicalOpcode.RPC_REPLY, errorPayload);
          server.send(errorFrame.buffer as ArrayBuffer);
        } catch (inner) {
          console.error("Failed to send ONP error frame:", inner);
          server.close(1011, "Internal Security Failure");
        }
      }
    })();
  });

  server.addEventListener("close", () => {
    if (sessionToken) {
      void deleteSessionRecord(env, sessionToken);
      sessionToken = null;
      sessionUserRef = null;
    }
    onpSession.destroy();
  });

  return new Response(null, { status: 101, webSocket: client });
}

interface SessionCtx {
  readonly sessionToken: string | null;
  readonly sessionUserRef: string | null;
  setSession(token: string, userRef: string): void;
  clearSession(): void;
}

const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7;
/** License sessions die if Heartbeat is missed (seconds). */
const LICENSE_SESSION_TTL_SECONDS = 180;

function newOwnerId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function deleteOtherLicenseSessions(env: Env, licenseKey: string, keepToken: string): Promise<void> {
  if (!env.DB || !licenseKey) return;
  try {
    await env.DB.prepare("DELETE FROM sessions WHERE key = ? AND token != ?")
      .bind(licenseKey, keepToken)
      .run();
  } catch (err) {
    console.warn("[deleteOtherLicenseSessions]", err);
  }
}

function readPresentedSessionToken(args: Record<string, unknown>): string {
  const raw = args.sessionToken ?? args.__sessionToken;
  return typeof raw === "string" ? raw.trim() : "";
}

async function resumeSession(
  env: Env,
  args: Record<string, unknown>,
): Promise<{ token: string; userRef: string } | null> {
  // Never mint a session from a client-supplied key — only revive an existing token.
  const token = readPresentedSessionToken(args);
  if (!token) return null;
  const sessionRecord = await getSessionRecord(env, token) as {
    userRef?: string;
    lastHeartbeatAt?: string;
    createdAt?: string;
  } | null;
  if (!sessionRecord?.userRef) return null;
  const lastHb = Date.parse(sessionRecord.lastHeartbeatAt || sessionRecord.createdAt || "");
  if (!Number.isNaN(lastHb) && Date.now() - lastHb > LICENSE_SESSION_TTL_SECONDS * 1000) {
    await deleteSessionRecord(env, token);
    return null;
  }
  return { token, userRef: sessionRecord.userRef };
}

export async function dispatchRpc(
  method: string,
  args: Record<string, unknown>,
  env: Env,
  ctx: SessionCtx,
  clientIp = "",
): Promise<unknown> {
  // Global blacklist first (tenant bans re-checked after ownerId is known per method).
  const { hwid } = readDeviceArgs(args);
  const banCheck = await checkBlacklist(env, hwid, clientIp, null);
  if (banCheck.isBanned) {
    throw new Error(`DEVICE_BLACKLISTED: Access denied. ${banCheck.reason || "Your hardware ID or IP address has been banned."}`);
  }

  if (method === "Register") {
    const rawUsername = String(args.username ?? "").trim();
    const password = String(args.password ?? "");
    const { hwid, deviceId } = readDeviceArgs(args);

    if (!rawUsername) throw new Error("Username is required.");
    if (rawUsername.length < 3 || rawUsername.length > 24) throw new Error("Username must be between 3 and 24 characters long.");
    const USERNAME_REGEX = /^[a-zA-Z0-9_-]+$/;
    if (!USERNAME_REGEX.test(rawUsername)) throw new Error("Username can only contain letters, numbers, underscores, and hyphens.");

    const reserved = ["admin", "administrator", "root", "system", "moderator", "guest", "support", "opela", "security", "null", "undefined"];
    if (reserved.includes(rawUsername.toLowerCase())) throw new Error("This username is reserved. Please choose another username.");

    if (!password || password.length < 8) throw new Error("Password must be at least 8 characters long.");
    if (password.length > 128) throw new Error("Password cannot exceed 128 characters.");
    if (!hwid || !deviceId) throw new Error("DEVICE_MISMATCH: Missing device identity.");

    const canonicalKey = `user:${rawUsername.toLowerCase()}`;
    const existing = await loadUserByKey(env, canonicalKey);
    if (existing) throw new Error("A user with this username already exists.");

    const hash = await hashPassword(password);
    const userRef = `user:${rawUsername}`;
    const token = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const userRecord: UserRecord = {
      username: rawUsername,
      userRef,
      passwordHash: hash,
      role: "User",
      status: "active",
      entitlements: [],
      isGuest: false,
      createdAt: nowIso,
      lastLoginAt: nowIso,
      boundHwid: hwid,
      boundDeviceId: deviceId,
      boundIp: clientIp || null,
      activeSessionToken: token,
      lastHeartbeatAt: nowIso,
    };

    await saveUserRecord(env, userRecord);
    try {
      await env.USERS_KV.put(canonicalKey, JSON.stringify(userRecord));
      if (canonicalKey !== `user:${rawUsername}`) {
        await env.USERS_KV.put(`user:${rawUsername}`, JSON.stringify(userRecord));
      }
      await addUserToIndex(env, rawUsername);
    } catch {}

    const sessionData = {
      userRef,
      username: rawUsername,
      role: "User",
      hwid,
      deviceId,
      ip: clientIp || null,
      createdAt: nowIso,
    };
    await saveSessionRecord(env, token, sessionData);
    ctx.setSession(token, userRef);

    void logActivity(env, {
      type: "user_registered",
      username: rawUsername,
      status: "success",
      details: "New user registered via loader",
    });

    return {
      sessionToken: token,
      userRef,
      account: {
        username: rawUsername,
        userRef,
        isGuest: false,
        authenticatedAt: nowIso,
        status: "active",
      },
    };
  }

  if (method === "Init") {
    const ownerId = String(args.ownerId ?? "").trim();
    const appId = String(args.appId ?? args.productId ?? "").trim();
    const version = String(args.version ?? "").trim() || "1.0.0";
    if (!ownerId || !appId) throw new Error("ownerId and appId are required.");
    const products = await getProducts(env);
    const app = products.find(
      (p) => (p.id === appId || p.slug === appId) && p.ownerId === ownerId,
    );
    if (!app) throw new Error("Unknown application. Check ownerId and appId.");
    if (app.isPaused) throw new Error("Application is paused.");

    const tenantBan = await checkBlacklist(env, hwid, clientIp, app.ownerId || ownerId);
    if (tenantBan.isBanned) {
      throw new Error(`DEVICE_BLACKLISTED: Access denied. ${tenantBan.reason || "Banned."}`);
    }

    if (app.features?.minVersionGate !== false && app.minVersion && version) {
      if (compareSemver(version, app.minVersion) < 0) {
        throw new Error(
          `UPDATE_REQUIRED: Client version v${version} is outdated. Minimum required is v${app.minVersion}.${app.downloadUrl ? ` Download update at: ${app.downloadUrl}` : ""}`
        );
      }
    }

    const scoped = toPublicProduct(app);
    return {
      success: true,
      message: "Initialized",
      ownerId: scoped.ownerId || ownerId,
      appId: scoped.id,
      name: scoped.name,
      version: scoped.version,
      minVersion: scoped.minVersion || null,
      downloadUrl: scoped.downloadUrl || null,
      serviceStatus: scoped.serviceStatus ?? null,
      updateStatus: scoped.updateStatus ?? null,
      news: scoped.news ?? null,
      compatibilityNotice: scoped.compatibilityNotice ?? null,
      features: scoped.features,
      clientVersion: version,
    };
  }

  if (method === "License" || method === "AuthenticateKey") {
    const rawKey = String(args.key ?? args.licenseKey ?? "").trim().toUpperCase();
    const { hwid, deviceId } = readDeviceArgs(args);
    const ownerId = String(args.ownerId ?? "").trim();
    const appId = String(args.appId ?? args.productId ?? "").trim();

    if (!rawKey) throw new Error("License key is required.");
    if (rawKey.length < 4 || rawKey.length > 128) throw new Error("Invalid license key format.");
    if (!/^[A-Z0-9_-]+$/.test(rawKey)) throw new Error("License key contains invalid characters.");
    if (!hwid || !deviceId) throw new Error("hwid and deviceId are required.");
    if (!ownerId || !appId) throw new Error("ownerId and appId are required.");

    const keyRecord = await getLicenseKey(env, rawKey);
    if (!keyRecord) throw new Error("Invalid license key.");
    const canonicalKey = keyRecord.key;

    if (keyRecord.status === "revoked") throw new Error("This license key has been revoked.");
    if (keyRecord.status === "suspended") throw new Error("This license key is temporarily suspended.");
    if (keyRecord.status === "expired") throw new Error("This license key has expired.");

    // Multi-device binding enforcement (up to maxDevices)
    const maxDevices = Math.max(1, keyRecord.maxDevices || 1);
    let boundDevices: string[] = [];
    if (Array.isArray(keyRecord.boundDevices) && keyRecord.boundDevices.length > 0) {
      boundDevices = keyRecord.boundDevices.map((d) => String(d).trim()).filter(Boolean);
    } else if (keyRecord.deviceHwid) {
      boundDevices = keyRecord.deviceHwid.split(",").map((d) => d.trim()).filter(Boolean);
    }

    if (!boundDevices.includes(hwid)) {
      if (boundDevices.length >= maxDevices) {
        throw new Error(`DEVICE_LIMIT_REACHED: Key is already bound to maximum allowed devices (${maxDevices}).`);
      }
      boundDevices.push(hwid);
    }
    keyRecord.boundDevices = boundDevices;
    keyRecord.deviceHwid = boundDevices.join(",");

    const products = await getProducts(env);
    const matchedProduct = products.find((p) => p.id === keyRecord.productId || p.slug === keyRecord.productId);
    if (!matchedProduct) throw new Error("Product associated with this key was not found.");
    if (matchedProduct.id !== appId && matchedProduct.slug !== appId) {
      throw new Error("License key does not belong to this application.");
    }
    if (matchedProduct.ownerId && matchedProduct.ownerId !== ownerId) {
      throw new Error("ownerId does not match this application.");
    }
    if (matchedProduct.isPaused) throw new Error("This application is temporarily paused.");

    const licenseBan = await checkBlacklist(env, hwid, clientIp, matchedProduct.ownerId || ownerId);
    if (licenseBan.isBanned) {
      throw new Error(`DEVICE_BLACKLISTED: Access denied. ${licenseBan.reason || "Banned."}`);
    }

    // Suspicious Login and Key-Sharing Service: check active concurrent sessions across distinct IPs
    if (env.DB) {
      try {
        const { results } = await env.DB.prepare(
          "SELECT ip, hwid, createdAt, lastHeartbeatAt FROM sessions WHERE key = ? ORDER BY lastHeartbeatAt DESC"
        ).bind(canonicalKey).all<Record<string, unknown>>();

        if (results && results.length > 0) {
          const nowMs = Date.now();
          const activeSessions = results.filter((s) => {
            const hb = Date.parse(String(s.lastHeartbeatAt || s.createdAt || ""));
            return !Number.isNaN(hb) && (nowMs - hb < 300 * 1000);
          });

          const distinctIps = new Set(activeSessions.map((s) => String(s.ip || "")).filter(Boolean));
          if (clientIp && !distinctIps.has(clientIp) && distinctIps.size > 0) {
            keyRecord.suspiciousFlag = true;
            void logActivity(env, {
              type: "suspicious_login",
              username: canonicalKey,
              productId: matchedProduct.id,
              status: "warning",
              ip: clientIp,
              details: `Simultaneous key-sharing alert: key accessed from IP ${clientIp} while active on ${Array.from(distinctIps).join(", ")}`,
            });
            voidWebhook(env, "suspicious.keysharing", {
              title: "⚠️ Suspicious Key-Sharing Detected",
              description: `License key \`${canonicalKey}\` was accessed from multiple distinct IP addresses simultaneously.`,
              color: 0xffa500,
              fields: [
                { name: "Key", value: `\`${canonicalKey}\``, inline: true },
                { name: "Product", value: matchedProduct.name, inline: true },
                { name: "Connecting IP", value: clientIp || "Unknown", inline: true },
                { name: "Active IPs", value: Array.from(distinctIps).join(", "), inline: false },
                { name: "Bound Devices", value: `${boundDevices.length} / ${maxDevices}`, inline: true },
              ],
              ownerId: matchedProduct.ownerId || null,
            });
          }
        }
      } catch (checkErr) {
        console.warn("[suspicious check error]", checkErr);
      }
    }

    const nowIso = new Date().toISOString();
    const durationHours = resolveKeyDurationHours(keyRecord);
    const isFirstActivation = !keyRecord.activatedAt;

    if (isFirstActivation) {
      keyRecord.activatedAt = nowIso;
      keyRecord.durationHours = durationHours;
      keyRecord.durationDays = durationHours == null ? null : durationHours / 24;
      keyRecord.expiresAt =
        durationHours == null
          ? "Lifetime"
          : new Date(Date.now() + durationHours * 3600 * 1000).toISOString();
      keyRecord.usedCount = (keyRecord.usedCount || 0) + 1;

      voidWebhook(env, "key.activated", {
        title: "⚡ License Key Activated",
        description: `Key \`${canonicalKey}\` was activated for product \`${matchedProduct.name}\`.`,
        color: 0x30d158,
        fields: [
          { name: "Key", value: `\`${canonicalKey}\``, inline: true },
          { name: "Product", value: matchedProduct.name, inline: true },
          { name: "HWID", value: `\`${hwid.slice(0, 16)}...\``, inline: true },
          { name: "IP Address", value: clientIp || "Unknown", inline: true },
          { name: "Expires At", value: keyRecord.expiresAt || "Lifetime", inline: true },
        ],
        ownerId: matchedProduct.ownerId || null,
      });
    } else if (keyRecord.expiresAt && !isLifetimeExpiry(keyRecord.expiresAt) && isExpiredExpiry(keyRecord.expiresAt)) {
      keyRecord.status = "expired";
      await saveLicenseKey(env, keyRecord);
      throw new Error("This license key has expired.");
    }

    keyRecord.status = "active";
    keyRecord.lastUsedAt = nowIso;
    if (clientIp) {
      keyRecord.boundIp = keyRecord.boundIp || clientIp;
      keyRecord.lastIp = clientIp;
    }
    await saveLicenseKey(env, keyRecord);

    const token = crypto.randomUUID();
    const sessionData = {
      userRef: `key:${canonicalKey}`,
      username: canonicalKey,
      key: canonicalKey,
      productId: matchedProduct.id,
      ownerId: matchedProduct.ownerId || ownerId,
      role: "User",
      hwid,
      deviceId,
      ip: clientIp || null,
      createdAt: nowIso,
      lastHeartbeatAt: nowIso,
      expiresAt: keyRecord.expiresAt,
    };
    await saveSessionRecord(env, token, sessionData, LICENSE_SESSION_TTL_SECONDS);

    if (maxDevices > 1 && env.DB) {
      try {
        await env.DB.prepare("DELETE FROM sessions WHERE key = ? AND token != ? AND hwid = ?")
          .bind(canonicalKey, token, hwid)
          .run();
      } catch {}
    } else {
      await deleteOtherLicenseSessions(env, canonicalKey, token);
    }
    ctx.setSession(token, `key:${canonicalKey}`);

    void logActivity(env, {
      type: "license.login",
      username: canonicalKey,
      productId: matchedProduct.id,
      status: "success",
      details: `ONP license ok owner=${ownerId} app=${matchedProduct.id}`,
    });

    const isVip = isKeyVip(keyRecord);
    return {
      success: true,
      sessionToken: token,
      token,
      userRef: `key:${canonicalKey}`,
      username: canonicalKey,
      status: "active",
      isGuest: false,
      isVip,
      tier: isVip ? "VIP" : "Normal",
      ownerId: matchedProduct.ownerId || ownerId,
      appId: matchedProduct.id,
      productId: matchedProduct.id,
      expiresAt: isLifetimeExpiry(keyRecord.expiresAt) ? null : keyRecord.expiresAt,
      account: {
        username: canonicalKey,
        userRef: `key:${canonicalKey}`,
        isGuest: false,
        authenticatedAt: nowIso,
        status: "active",
        isVip,
        tier: isVip ? "VIP" : "Normal",
      },
      product: {
        id: matchedProduct.id,
        name: matchedProduct.name,
        version: matchedProduct.version,
        ownerId: matchedProduct.ownerId || ownerId,
      },
    };
  }

  if (method === "Authenticate") {
    if (args.key || (!args.password && args.username)) {
      return dispatchRpc("AuthenticateKey", { ...args, key: args.key ?? args.username }, env, ctx, clientIp);
    }
    const rawUsername = String(args.username ?? "").trim();
    const password = String(args.password ?? "");
    const { hwid, deviceId } = readDeviceArgs(args);
    if (!rawUsername || !password) throw new Error("Username and password are required.");

    let userJson = await loadUserByKey(env, `user:${rawUsername.toLowerCase()}`);
    if (!userJson) {
      userJson = await loadUserByKey(env, `user:${rawUsername}`);
    }
    if (!userJson) throw new Error("Invalid credentials.");
    assertNotBanned(userJson);

    const check = await verifyPassword(password, userJson.passwordHash || "");
    if (!check.ok) {
      void logActivity(env, {
        type: "failed_login",
        username: rawUsername,
        status: "failure",
        details: "Invalid password attempt via loader",
      });
      throw new Error("Invalid credentials.");
    }
    if (check.needsRehash) {
      userJson.passwordHash = await hashPassword(password);
    }

    bindOrValidateDevice(userJson, hwid, deviceId, clientIp);

    const token = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    await setActiveSessionToken(userJson, token);
    userJson.lastLoginAt = nowIso;
    userJson.lastHeartbeatAt = nowIso;
    await saveUserRecord(env, userJson);

    const sessionData = {
      userRef: userJson.userRef,
      username: userJson.username,
      role: userJson.role || "User",
      hwid,
      deviceId,
      ip: clientIp || null,
      createdAt: nowIso,
    };
    await saveSessionRecord(env, token, sessionData);
    ctx.setSession(token, userJson.userRef);

    void logActivity(env, {
      type: "login",
      username: rawUsername,
      status: "success",
      details: "User logged in via loader",
    });

    return {
      sessionToken: token,
      userRef: userJson.userRef,
      account: {
        username: userJson.username,
        userRef: userJson.userRef,
        isGuest: userJson.isGuest,
        authenticatedAt: nowIso,
        status: userJson.status || "active",
      },
    };
  }

  // Heartbeat + all other methods require a session.
  let effectiveToken = ctx.sessionToken;
  let effectiveUserRef = ctx.sessionUserRef;

  if (!effectiveToken) {
    const resumed = await resumeSession(env, args);
    if (resumed) {
      effectiveToken = resumed.token;
      effectiveUserRef = resumed.userRef;
      ctx.setSession(effectiveToken, effectiveUserRef);
    }
  }

  if (method === "Heartbeat") {
    if (!effectiveToken) throw new Error("Not authenticated.");
    const { hwid, deviceId } = readDeviceArgs(args);
    if (!hwid || !deviceId) throw new Error("hwid and deviceId are required.");

    if (args.isClean === false || args.debugger === true || (typeof args.flags === "number" && args.flags > 0)) {
      await deleteSessionRecord(env, effectiveToken);
      ctx.clearSession();
      void logActivity(env, {
        type: "security_violation",
        status: "failure",
        details: `Client runtime tampering detected (flags: ${args.flags}, debugger: ${args.debugger})`,
      });
      throw new Error("SECURITY_BREACH: Client runtime integrity check failed.");
    }

    const sessionRecord = await getSessionRecord(env, effectiveToken) as {
      userRef?: string;
      username?: string;
      hwid?: string;
      deviceId?: string;
      ip?: string | null;
      key?: string;
      productId?: string;
      lastHeartbeatAt?: string;
      createdAt?: string;
    } | null;

    if (!sessionRecord?.userRef) throw new Error("Session expired. Sign in again.");

    const lastHb = Date.parse(sessionRecord.lastHeartbeatAt || sessionRecord.createdAt || "");
    if (!Number.isNaN(lastHb) && Date.now() - lastHb > LICENSE_SESSION_TTL_SECONDS * 1000) {
      await deleteSessionRecord(env, effectiveToken);
      ctx.clearSession();
      throw new Error("Session expired. Sign in again.");
    }

    if (sessionRecord.hwid && sessionRecord.hwid !== hwid) {
      await deleteSessionRecord(env, effectiveToken);
      ctx.clearSession();
      throw new Error("DEVICE_MISMATCH: HWID does not match session.");
    }
    if (sessionRecord.deviceId && sessionRecord.deviceId !== deviceId) {
      await deleteSessionRecord(env, effectiveToken);
      ctx.clearSession();
      throw new Error("DEVICE_MISMATCH: deviceId does not match session.");
    }

    // Enforce binary checksum validation if product has registered allowedChecksums
    const targetProdId = sessionRecord.productId || (sessionRecord.userRef.startsWith("key:") ? (await getLicenseKey(env, sessionRecord.userRef.replace(/^key:/, "")))?.productId : undefined);
    if (targetProdId && targetProdId !== "*") {
      const manifest = await getProductManifest(env, targetProdId);
      const products = await getProducts(env);
      const prod = products.find((p) => p.id === targetProdId || p.slug === targetProdId);
      const allowed = (prod?.allowedChecksums?.length ? prod.allowedChecksums : manifest?.allowedChecksums || []) as string[];
      if (allowed && allowed.length > 0) {
        const rawChecksum = String(args.checksum ?? "").trim();
        const hexChecksum = String(args.checksumHex ?? "").trim().toLowerCase();
        const match = allowed.some((valid) => {
          const v = String(valid).trim().toLowerCase();
          return v === rawChecksum || v === hexChecksum;
        });
        if (!match) {
          await deleteSessionRecord(env, effectiveToken);
          ctx.clearSession();
          void logActivity(env, {
            type: "security_violation",
            status: "failure",
            details: `Binary checksum mismatch in Heartbeat for ${targetProdId}: client reported ${hexChecksum || rawChecksum}, allowed: [${allowed.join(", ")}]`,
          });
          throw new Error("SECURITY_BREACH: Client binary integrity mismatch. Session terminated.");
        }
      }
    }

    if (sessionRecord.userRef.startsWith("key:")) {
      const rawKey = sessionRecord.userRef.replace(/^key:/, "");
      const keyRecord = await getLicenseKey(env, rawKey);
      if (!keyRecord) {
        await deleteSessionRecord(env, effectiveToken);
        ctx.clearSession();
        throw new Error("SESSION_REVOKED: Session terminated. Invalid license key.");
      }
      if (keyRecord.status === "revoked") {
        await deleteSessionRecord(env, effectiveToken);
        ctx.clearSession();
        throw new Error("SESSION_REVOKED: This license key has been revoked.");
      }
      if (keyRecord.status === "suspended") {
        await deleteSessionRecord(env, effectiveToken);
        ctx.clearSession();
        throw new Error("SESSION_REVOKED: This license key is temporarily suspended.");
      }
      if (keyRecord.expiresAt && !isLifetimeExpiry(keyRecord.expiresAt) && isExpiredExpiry(keyRecord.expiresAt)) {
        await expireLicenseKey(env, rawKey);
        await deleteSessionRecord(env, effectiveToken);
        ctx.clearSession();
        throw new Error("SESSION_REVOKED: This license key has expired.");
      }
      if (!isDeviceBound(keyRecord.deviceHwid, hwid)) {
        await deleteSessionRecord(env, effectiveToken);
        ctx.clearSession();
        throw new Error("DEVICE_MISMATCH: HWID does not match key binding.");
      }

      const products = await getProducts(env);
      const product = products.find((p) => p.id === keyRecord.productId || p.slug === keyRecord.productId);
      if (!product || product.isPaused) throw new Error("Application is paused.");

      const nowIso = new Date().toISOString();
      await touchLicenseKey(env, rawKey, nowIso, clientIp);
      await saveSessionRecord(
        env,
        effectiveToken,
        {
          ...sessionRecord,
          hwid,
          deviceId,
          ip: clientIp || sessionRecord.ip || null,
          lastHeartbeatAt: nowIso,
        },
        LICENSE_SESSION_TTL_SECONDS,
      );

      return { ok: true, success: true, status: keyRecord.status || "active" };
    }

    const rawUser = sessionRecord.userRef.replace(/^user:/, "");
    let userJson = await loadUserByKey(env, `user:${rawUser.toLowerCase()}`);
    if (!userJson) userJson = await loadUserByKey(env, `user:${rawUser}`);
    if (!userJson) {
      await deleteSessionRecord(env, effectiveToken);
      ctx.clearSession();
      throw new Error("SESSION_REVOKED: Session expired. Sign in again.");
    }
    if (userJson.status === "suspended" || userJson.status === "banned" || userJson.status === "deactivated") {
      await deleteSessionRecord(env, effectiveToken);
      ctx.clearSession();
      throw new Error("SESSION_REVOKED: Your account has been suspended or deactivated.");
    }

    bindOrValidateDevice(userJson, hwid || sessionRecord.hwid || "", deviceId || sessionRecord.deviceId || "", clientIp);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const userLastHb = userJson.lastHeartbeatAt ? Date.parse(userJson.lastHeartbeatAt) : NaN;
    // Count continuous online time when heartbeats arrive within 3 minutes of each other.
    if (!Number.isNaN(userLastHb) && nowMs - userLastHb > 0 && nowMs - userLastHb <= 3 * 60 * 1000) {
      userJson.totalPlaySeconds = (userJson.totalPlaySeconds || 0) + Math.floor((nowMs - userLastHb) / 1000);
    } else {
      userJson.playSessionStartedAt = nowIso;
    }
    userJson.lastHeartbeatAt = nowIso;
    await saveUserRecord(env, userJson);
    await saveSessionRecord(env, effectiveToken, {
      ...sessionRecord,
      hwid: hwid || sessionRecord.hwid,
      deviceId: deviceId || sessionRecord.deviceId,
      ip: clientIp || sessionRecord.ip || null,
      lastHeartbeatAt: userJson.lastHeartbeatAt,
    });

    return { ok: true, status: userJson.status || "active" };
  }

  if (method === "GetProducts") {
    // Closed catalog — clients must already know ownerId + appId from the seller.
    return [];
  }

  if (!effectiveToken) {
    const presented = readPresentedSessionToken(args);
    throw new Error(presented ? "Session expired. Sign in again." : "Not authenticated.");
  }

  // Validate active session + ban for authenticated calls.
  {
    if (effectiveUserRef?.startsWith("key:")) {
      const rawKey = effectiveUserRef.replace(/^key:/, "");
      const keyRecord = await getLicenseKey(env, rawKey);
      if (!keyRecord) throw new Error("Session expired or invalid key.");
      if (keyRecord.status === "revoked") throw new Error("This license key has been revoked.");
      if (keyRecord.status === "suspended") throw new Error("This license key is temporarily suspended.");
      if (keyRecord.expiresAt && !isLifetimeExpiry(keyRecord.expiresAt) && isExpiredExpiry(keyRecord.expiresAt)) {
        await expireLicenseKey(env, rawKey);
        throw new Error("This license key has expired.");
      }
      const { hwid } = readDeviceArgs(args);
      if (keyRecord.deviceHwid && hwid && !isDeviceBound(keyRecord.deviceHwid, hwid)) {
        throw new Error("DEVICE_MISMATCH: HWID does not match key binding.");
      }
    } else {
      const rawUser = effectiveUserRef?.replace(/^user:/, "") ?? "";
      let userJson = await loadUserByKey(env, `user:${rawUser.toLowerCase()}`);
      if (!userJson) userJson = await loadUserByKey(env, `user:${rawUser}`);
      if (userJson) {
        assertNotBanned(userJson);
        const { hwid, deviceId } = readDeviceArgs(args);
        if (hwid || deviceId) {
          bindOrValidateDevice(userJson, hwid || userJson.boundHwid || "", deviceId || userJson.boundDeviceId || "", clientIp);
        }
      }
    }
  }

  if (method === "GetEntitlements") {
    if (effectiveUserRef?.startsWith("key:")) {
      const rawKey = effectiveUserRef.replace(/^key:/, "");
      const keyRecord = await getLicenseKey(env, rawKey);
      if (!keyRecord || keyRecord.status === "revoked" || keyRecord.status === "suspended") return [];
      if (keyRecord.expiresAt && !isLifetimeExpiry(keyRecord.expiresAt) && isExpiredExpiry(keyRecord.expiresAt)) return [];
      
      const exp = isLifetimeExpiry(keyRecord.expiresAt) ? null : keyRecord.expiresAt;
      const isVip = isKeyVip(keyRecord);
      return [{
        productId: keyRecord.productId,
        isEntitled: true,
        expiresAt: exp,
        licenseKey: keyRecord.key,
        message: null,
        isVip,
        tier: isVip ? "VIP" : "Normal",
      }];
    }

    const rawUser = effectiveUserRef?.replace(/^user:/, "") ?? "";
    let userJson = await loadUserByKey(env, `user:${rawUser.toLowerCase()}`);
    if (!userJson) {
      userJson = await loadUserByKey(env, `user:${rawUser}`);
    }
    if (!userJson) return [];
    const products = await getProducts(env);
    const active = await syncActiveEntitlements(env, userJson);
    const nowMs = Date.now();
    return active.map((entry) => {
      let effectiveExpiresAt = isLifetimeExpiry(entry.expiresAt) ? null : entry.expiresAt;
      if (effectiveExpiresAt) {
        const prod = products.find((p) => p.id === entry.productId || p.slug === entry.productId);
        if (prod && prod.isPaused && prod.pausedAt) {
          const pausedAtMs = Date.parse(prod.pausedAt);
          if (!Number.isNaN(pausedAtMs)) {
            const pauseElapsed = Math.max(0, nowMs - pausedAtMs);
            const origMs = Date.parse(effectiveExpiresAt);
            if (!Number.isNaN(origMs)) {
              effectiveExpiresAt = new Date(origMs + pauseElapsed).toISOString();
            }
          }
        }
      }
      return {
        productId: entry.productId,
        isEntitled: true,
        expiresAt: effectiveExpiresAt,
        licenseKey: entry.licenseKey ?? null,
        message: null,
      };
    });
  }

  if (method === "GetManifest") {
    const productId = String(args.productId ?? "");
    await assertSessionEntitled(env, effectiveUserRef, productId);
    const products = await getProducts(env);
    const catalogProduct = products.find((item) => item.id === productId || item.slug === productId);
    if (catalogProduct && catalogProduct.features?.customFiles === false) {
      return {
        productId,
        version: catalogProduct.version || "1.0.0",
        executable: null,
        files: [],
        customFilesEnabled: false,
      };
    }

    const manifest = await getProductManifest(env, productId);
    if (!manifest) throw new Error("Product manifest not found.");

    const files = await listProductFileMetas(env, productId);

    return {
      ...manifest,
      productId: manifest.productId || productId,
      // Files are fetched through short-lived AuthorizeProduct grants.
      runtimeDelivery: "authorize-grant",
      files: files.map((meta) => ({
        fileName: meta.fileName,
        sha256: meta.sha256,
        sizeBytes: meta.sizeBytes,
      })),
      customFilesEnabled: true,
    };
  }

  if (method === "AuthorizeProduct") {
    const productId = String(args.productId ?? "");
    const products = await getProducts(env);
    const catalogProduct = products.find((item) => item.id === productId || item.slug === productId);
    if (!catalogProduct) {
      throw new Error("Product not found.");
    }
    if (catalogProduct.isPaused) {
      throw new Error("This product is temporarily paused.");
    }

    // Server-Side Client Integrity Attestation Check
    if (args.isClean === false || args.debugger === true || (typeof args.flags === "number" && args.flags > 0)) {
      void logActivity(env, {
        type: "security_violation",
        status: "failure",
        details: `Unauthorized client state on AuthorizeProduct for ${catalogProduct.id} (flags: ${args.flags}, debugger: ${args.debugger})`,
      });
      throw new Error("SECURITY_BREACH: Client runtime integrity check failed.");
    }

    // Verify binary checksum if allowedChecksums registered for this product
    const manifest = await getProductManifest(env, catalogProduct.id);
    const allowed = (catalogProduct.allowedChecksums?.length ? catalogProduct.allowedChecksums : manifest?.allowedChecksums || []) as string[];
    if (allowed && allowed.length > 0) {
      const rawChecksum = String(args.checksum ?? "").trim();
      const hexChecksum = String(args.checksumHex ?? "").trim().toLowerCase();
      const match = allowed.some((valid) => {
        const v = String(valid).trim().toLowerCase();
        return v === rawChecksum || v === hexChecksum;
      });
      if (!match) {
        void logActivity(env, {
          type: "security_violation",
          status: "failure",
          details: `Binary checksum mismatch for ${catalogProduct.id}: reported ${hexChecksum || rawChecksum}, allowed: [${allowed.join(", ")}]`,
        });
        throw new Error("SECURITY_BREACH: Binary integrity verification failed. Unregistered or modified build.");
      }
    }

    if (effectiveUserRef?.startsWith("key:")) {
      const rawKey = effectiveUserRef.replace(/^key:/, "");
      const keyRecord = await getLicenseKey(env, rawKey);
      if (!keyRecord) {
        throw new Error("Product is not entitled.");
      }
      if (keyRecord.status === "revoked") throw new Error("This license key has been revoked.");
      if (keyRecord.status === "suspended") throw new Error("This license key is temporarily suspended.");
      if (keyRecord.expiresAt && !isLifetimeExpiry(keyRecord.expiresAt) && isExpiredExpiry(keyRecord.expiresAt)) {
        throw new Error("This license key has expired.");
      }
      if (keyRecord.productId && keyRecord.productId !== "*" && keyRecord.productId !== catalogProduct.id && keyRecord.productId !== productId) {
        throw new Error("This license key is only valid for " + keyRecord.productId + ".");
      }

      if (!effectiveToken) throw new Error("Not authenticated.");
      const runtimeFiles = catalogProduct.features?.customFiles === false
        ? []
        : await issueRuntimeDelivery(env, catalogProduct.id, rawKey, effectiveToken);

      void logActivity(env, {
        type: "product_access",
        username: rawKey,
        productId: catalogProduct.id,
        status: "success",
        details: `Authorized launch for ${catalogProduct.id} via key session (runtimeFiles=${runtimeFiles.length})`,
      });

      return {
        productId: catalogProduct.id,
        grantToken: crypto.randomUUID(),
        executionSeed: crypto.randomUUID(),
        expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
        licenseExpiresAt: isLifetimeExpiry(keyRecord.expiresAt) ? null : keyRecord.expiresAt,
        runtime: {
          delivery: "aes-256-gcm-blob",
          files: runtimeFiles,
        },
      };
    }

    const username = effectiveUserRef?.replace(/^user:/, "") ?? "";
    const userJson = await loadUserByKey(env, `user:${username.toLowerCase()}`);
    if (!userJson) {
      throw new Error("Product is not entitled.");
    }
    const active = await syncActiveEntitlements(env, userJson);
    const entitlement = active.find((entry) => entry.productId === productId || entry.productId === catalogProduct.id);
    if (!entitlement) {
      throw new Error("Product is not entitled or license expired.");
    }
    if (!effectiveToken) throw new Error("Not authenticated.");
    const runtimeFiles = catalogProduct.features?.customFiles === false
      ? []
      : await issueRuntimeDelivery(env, catalogProduct.id, username, effectiveToken);

    void logActivity(env, {
      type: "product_access",
      username,
      productId: catalogProduct.id,
      status: "success",
      details: `Authorized launch for ${catalogProduct.id} (runtimeFiles=${runtimeFiles.length})`,
    });
    return {
      productId: catalogProduct.id,
      grantToken: crypto.randomUUID(),
      executionSeed: crypto.randomUUID(),
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      licenseExpiresAt: isLifetimeExpiry(entitlement.expiresAt) ? null : entitlement.expiresAt,
      runtime: {
        delivery: "aes-256-gcm-blob",
        files: runtimeFiles,
      },
    };
  }

  if (method === "CheckUpdate") {
    const productId = String(args.productId ?? "");
    await assertSessionEntitled(env, effectiveUserRef, productId);
    const manifest = await getProductManifest(env, productId);
    if (!manifest) throw new Error("Product manifest not found.");
    return {
      productId,
      currentVersion: manifest.version,
      availableVersion: manifest.version,
      updateAvailable: false,
      downloadSizeBytes: manifest.sizeBytes ?? 0,
    };
  }

  if (method === "DownloadMetadata") {
    const productId = String(args.productId ?? "");
    await assertSessionEntitled(env, effectiveUserRef, productId);
    const manifest = await getProductManifest(env, productId);
    if (!manifest) throw new Error("Product manifest not found.");
    return {
      productId,
      version: manifest.version,
      downloadUrl: manifest.downloadUrl ?? null,
      sha256: manifest.sha256 ?? null,
      sizeBytes: manifest.sizeBytes ?? 0,
    };
  }

  if (method === "App.Update") {
    const currentVersion = String(args.currentVersion ?? "0.0.0").trim() || "0.0.0";
    const record = await getAppSetting<LoaderUpdateRecord>(env, "loader:update:current", env.CATALOG_KV);
    if (!record || record.enabled === false) {
      return {
        currentVersion,
        availableVersion: currentVersion,
        updateAvailable: false,
        downloadUrl: "",
        sha256: "",
        sizeBytes: 0,
        mandatory: false,
        releaseNotes: null,
      };
    }

    const availableVersion = String(record.version || "").trim();
    const updateAvailable = availableVersion.length > 0
      && compareSemver(availableVersion, currentVersion) > 0
      && Boolean(record.downloadUrl)
      && Boolean(record.sha256);

    return {
      currentVersion,
      availableVersion: availableVersion || currentVersion,
      updateAvailable,
      // Kept for legacy loaders that still HTTP-fetch the package.
      // Current loaders ignore this and use Download.Chunk over ONP.
      downloadUrl: updateAvailable ? String(record.downloadUrl) : "",
      sha256: updateAvailable ? String(record.sha256).toLowerCase() : "",
      sizeBytes: Number(record.sizeBytes) || 0,
      mandatory: Boolean(record.mandatory),
      releaseNotes: record.releaseNotes || null,
    };
  }

  if (method === "Download.Chunk") {
    const source = String(args.source ?? "").trim();

    if (source === "productFile") {
      // Large file blobs burn KV ops per chunk on one WebSocket and hit
      // "Too many API requests by single Worker invocation". Use HTTPS /api/download instead.
      throw new Error("Product files download directly over HTTPS (not via ONP chunks).");
    }

    if (source === "loaderUpdate") {
      // Large release ZIPs must be fetched by the client directly (downloadUrl from App.Update).
      // Relaying thousands of Range fetches through this Worker hits Cloudflare subrequest limits.
      throw new Error("Loader updates download directly from the release URL (not via ONP chunks).");
    }

    throw new Error(`Unknown download source: ${source}`);
  }

  if (method === "ActivateKey") {
    const productId = String(args.productId ?? "").trim();
    const licenseKey = String(args.licenseKey ?? "").trim().toUpperCase();
    const { hwid } = readDeviceArgs(args);

    if (!licenseKey) throw new Error("License key is required.");
    if (licenseKey.length < 4) throw new Error("Invalid license key format.");

    const rawUser = effectiveUserRef?.replace(/^user:/, "") ?? "";
    let userJson = await loadUserByKey(env, `user:${rawUser.toLowerCase()}`);
    if (!userJson) {
      userJson = await loadUserByKey(env, `user:${rawUser}`);
    }
    if (!userJson) throw new Error("User record not found.");
    assertNotBanned(userJson);

    let targetProductId = productId;
    let expiresAt: string | null = "Lifetime";

    const keyRecord = await getLicenseKey(env, licenseKey);
    if (!keyRecord) {
      throw new Error("Invalid license key.");
    }

    const products = await getProducts(env);
    const resolvedProductId = keyRecord.productId && keyRecord.productId !== "*" ? keyRecord.productId : targetProductId;
    const isProductPaused = products.some(
      (p) => (p.id === resolvedProductId || p.slug === resolvedProductId) && p.isPaused,
    );

    if (keyRecord.status === "revoked") throw new Error("This license key has been revoked.");
    if (keyRecord.status === "suspended") throw new Error("This license key is temporarily suspended.");
    if (!isProductPaused && (keyRecord.status === "expired" || (keyRecord.activatedAt && isExpiredExpiry(keyRecord.expiresAt)))) {
      keyRecord.status = "expired";
      await saveLicenseKey(env, keyRecord);
      throw new Error("This license key has expired.");
    }

    // One-time use: once redeemed by anyone, locked forever to that account.
    if (keyRecord.usedBy && keyRecord.usedBy.toLowerCase() !== rawUser.toLowerCase()) {
      throw new Error("This license key has already been used and cannot be redeemed again.");
    }
    if (keyRecord.activatedAt && keyRecord.usedBy && keyRecord.usedBy.toLowerCase() !== rawUser.toLowerCase()) {
      throw new Error("This license key has already been used and cannot be redeemed again.");
    }

    if (keyRecord.productId && keyRecord.productId !== "*" && targetProductId && keyRecord.productId !== targetProductId) {
      throw new Error(`This license key is only valid for ${keyRecord.productId}.`);
    }
    if (keyRecord.productId && keyRecord.productId !== "*") {
      targetProductId = keyRecord.productId;
    }

    const nowIso = new Date().toISOString();
    const durationHours = resolveKeyDurationHours(keyRecord);
    const isFirstActivation = !keyRecord.activatedAt;

    if (isFirstActivation) {
      keyRecord.activatedAt = nowIso;
      keyRecord.durationHours = durationHours;
      keyRecord.durationDays = durationHours == null ? null : durationHours / 24;
      if (durationHours == null) {
        keyRecord.expiresAt = "Lifetime";
      } else {
        keyRecord.expiresAt = new Date(Date.now() + durationHours * 3600 * 1000).toISOString();
      }
      keyRecord.usedCount = 1;
    } else if (!isProductPaused && isExpiredExpiry(keyRecord.expiresAt)) {
      keyRecord.status = "expired";
      await saveLicenseKey(env, keyRecord);
      throw new Error("This license key has expired.");
    }

    expiresAt = keyRecord.expiresAt ?? "Lifetime";
    keyRecord.status = "active";
    keyRecord.usedBy = rawUser;
    keyRecord.maxDevices = 1;
    keyRecord.deviceHwid = hwid || keyRecord.deviceHwid || null;
    keyRecord.lastUsedAt = nowIso;
    await saveLicenseKey(env, keyRecord);

    if (!targetProductId) throw new Error("Product ID is required for license activation.");

    const entitlements = normalizeEntitlements(userJson.entitlements);
    const existing = entitlements.find((entry) => entry.productId === targetProductId);
    const nextEntry: UserEntitlement = {
      productId: targetProductId,
      expiresAt,
      activatedAt: new Date().toISOString(),
      licenseKey,
    };

    if (existing && !isLifetimeExpiry(existing.expiresAt) && !isLifetimeExpiry(expiresAt)) {
      const existingMs = Date.parse(String(existing.expiresAt));
      const nextMs = Date.parse(String(expiresAt));
      if (!Number.isNaN(existingMs) && !Number.isNaN(nextMs) && existingMs > nextMs) {
        nextEntry.expiresAt = existing.expiresAt;
      }
    } else if (existing && isLifetimeExpiry(existing.expiresAt)) {
      nextEntry.expiresAt = "Lifetime";
    }

    const without = entitlements.filter((entry) => entry.productId !== targetProductId);
    without.push(nextEntry);
    userJson.entitlements = without;
    await saveUserRecord(env, userJson);

    void logActivity(env, {
      type: "key_activated",
      username: rawUser,
      productId: targetProductId,
      status: "success",
      details: `Activated key for ${targetProductId} (expires ${nextEntry.expiresAt ?? "Lifetime"})`,
    });

    return {
      ok: true,
      productId: targetProductId,
      expiresAt: nextEntry.expiresAt ?? "Lifetime",
      message: "License activated successfully!",
    };
  }

  if (method === "Logout" || method === "Revoke") {
    if (ctx.sessionToken) {
      await deleteSessionRecord(env, ctx.sessionToken);
    }
    ctx.clearSession();
    return { ok: true };
  }

  throw new Error(`Unknown method: ${method}`);
}

// ---------------------------------------------------------------------------
// Steam Game Update Watcher Helper
// ---------------------------------------------------------------------------

async function checkSteamUpdateForProduct(
  env: Env,
  product: CatalogProduct,
) {
  return steamCheckUpdate(env, product, {
    logActivity: ((e: any, entry: any, req?: any) => logActivity(e, entry, req)) as any,
  });
}

// ---------------------------------------------------------------------------
// HTTP Router (Fetch Handler)
// ---------------------------------------------------------------------------

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const startedAt = Date.now();
    const requestId = newRequestId();
    const url = new URL(request.url);
    const role = hostRole(url.hostname);

    const respond = (response: Response): Response => {
      const headers = new Headers(response.headers);
      headers.set("X-Request-Id", requestId);
      // Cloudflare Workers: WebSocket upgrade Responses must keep `webSocket`.
      // Rebuilding without it throws and surfaces as HTTP 500 on /ws.
      const ws = (response as Response & { webSocket?: WebSocket }).webSocket;
      const out = ws
        ? new Response(null, {
            status: 101,
            statusText: response.statusText,
            headers,
            webSocket: ws,
          })
        : new Response(response.body, {
            status: response.status,
            statusText: response.statusText,
            headers,
          });
      ctx.waitUntil(Promise.resolve().then(() => {
        logRequest(requestId, request, out.status, startedAt, { hostRole: role });
      }));
      return out;
    };

    if (request.method === "OPTIONS") {
      return respond(new Response(null, { status: 204, headers: corsHeaders(request) }));
    }

    // HTTP rate limit (settings.rateLimitPerMinute)
    if (url.pathname.startsWith("/api/")) {
      try {
        const settings = await getSystemSettings(env);
        const ip = request.headers.get("CF-Connecting-IP") || "unknown";
        const limited = await enforceHttpRateLimit(
          env.SESSIONS_KV,
          ip,
          settings.rateLimitPerMinute || DEFAULT_SETTINGS.rateLimitPerMinute,
        );
        if (limited.limited) {
          return respond(jsonResponse({ error: "Too many requests. Slow down." }, 429));
        }
      } catch (err) {
        log("warn", "rate_limit_check_failed", { requestId, error: String(err) });
      }
    }

    activeExecutionCtx = ctx;
    try {
      return respond(await handleFetch(request, env, url, role));
    } catch (err) {
      log("error", "unhandled_fetch_error", { requestId, error: String(err) });
      const safe = safeClientError(err);
      return respond(jsonResponse({ error: safe.error, requestId }, safe.status));
    } finally {
      // waitUntil already holds Discord delivery promises; drop the request-scoped handle.
      if (activeExecutionCtx === ctx) activeExecutionCtx = null;
    }
  },

  /* ─── CRON: Steam game-update watcher ─── */
  async scheduled(event: ScheduledEvent, env: Env, _ctx: ExecutionContext): Promise<void> {
    log("info", "steam_watcher_cron", { cron: event.cron });
    const products = await getProducts(env);
    const watchable = products.filter((p) => isSteamWatchEnabled(p));
    if (watchable.length === 0) {
      log("info", "steam_watcher_skip", { reason: "no_watchable_products" });
      return;
    }
    let dirty = false;
    for (const product of watchable) {
      const result = await checkSteamUpdateForProduct(env, product);
      if (result.updated || (!result.oldBuildId && result.newBuildId)) {
        dirty = true;
      }
    }
    if (dirty) {
      await saveProducts(env, products);
      log("info", "steam_watcher_saved", { products: watchable.length });
    }
  },
};

async function handleFetch(
  request: Request,
  env: Env,
  url: URL,
  role: HostRole,
): Promise<Response> {
    // Direct static downloads (SDK ZIP packages, tools)
    if (url.pathname.startsWith("/downloads/") && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    // --- Dedicated gateway host: Restricted API only ---
    if (role === "gateway") {
      if (url.pathname === "/ws") {
        return handleWebSocket(request, env, activeExecutionCtx || undefined);
      }

      if (isBrowserLike(request) || !hasClientHeader(request)) {
        return gatewayForbidden();
      }

      if (url.pathname === "/api/products" && request.method === "GET") {
        return jsonResponse({ error: "Not found" }, 404);
      }

      if (url.pathname === "/api/health" && request.method === "GET") {
        return jsonResponse({ ok: true, service: "opela-auth", host: "gateway" });
      }

      const gatewayBlobMatch = url.pathname.match(/^\/api\/blob\/([^/]+)$/);
      if (gatewayBlobMatch && request.method === "GET") {
        return serveRuntimeBlob(request, env, gatewayBlobMatch[1]);
      }

      const gatewayDownloadMatch = url.pathname.match(/^\/api\/download\/([^/]+)\/([^/]+)$/);
      if (gatewayDownloadMatch && request.method === "GET") {
        // Legacy plaintext download (session-auth). Prefer /api/blob/{grantId}.
        return serveProductFileDownload(request, env, gatewayDownloadMatch[1], gatewayDownloadMatch[2]);
      }

      return gatewayNotFound();
    }

    // --- WebSocket Gateway endpoint for panel and workers.dev ---
    if (url.pathname === "/ws") {
      return handleWebSocket(request, env, activeExecutionCtx || undefined);
    }

    // --- Public Catalog closed (apps are private; clients use ONP Init) ---
    if (url.pathname === "/api/products" && request.method === "GET") {
      return jsonResponse({ error: "Not found" }, 404);
    }

    if (url.pathname === "/api/health" && request.method === "GET") {
      return jsonResponse({ ok: true, service: "opela-auth" });
    }

    // Secure encrypted runtime blobs (grant from AuthorizeProduct over ONP).
    const publicBlobMatch = url.pathname.match(/^\/api\/blob\/([^/]+)$/);
    if (publicBlobMatch && request.method === "GET") {
      return serveRuntimeBlob(request, env, publicBlobMatch[1]);
    }

    // Legacy authenticated plaintext downloads — prefer /api/blob/{grantId}.
    const publicDownloadMatch = url.pathname.match(/^\/api\/download\/([^/]+)\/([^/]+)$/);
    if (publicDownloadMatch && request.method === "GET") {
      return serveProductFileDownload(request, env, publicDownloadMatch[1], publicDownloadMatch[2]);
    }

    // --- Developer Registration ---
    if ((url.pathname === "/api/developer/register" || url.pathname === "/api/admin/register" || url.pathname === "/api/seller/register") && request.method === "POST") {
      try {
        const body = (await request.json()) as { username?: string; password?: string };
        const username = String(body.username || "").trim();
        const password = String(body.password || "");
        if (username.length < 3 || username.length > 32) {
          return jsonResponse({ error: "Username must be 3-32 characters." }, 400);
        }
        if (!/^[a-zA-Z0-9_-]+$/.test(username)) {
          return jsonResponse({ error: "Username can only contain letters, numbers, underscores, and hyphens." }, 400);
        }
        if (["admin", "administrator", "root", "system", "support", "opela"].includes(username.toLowerCase())) {
          return jsonResponse({ error: "This username is reserved." }, 400);
        }
        if (password.length < 8) return jsonResponse({ error: "Password must be at least 8 characters." }, 400);

        if (env.DB) {
          try {
            const existingSeller = await env.DB.prepare("SELECT id FROM sellers WHERE username = ?").bind(username.toLowerCase()).first();
            if (existingSeller) return jsonResponse({ error: "Username already taken." }, 409);
          } catch {}
        }
        const existing = await loadUserByKey(env, `user:${username.toLowerCase()}`);
        if (existing) return jsonResponse({ error: "Username already taken." }, 409);

        const nowIso = new Date().toISOString();
        const ownerId = newOwnerId();
        const hash = await hashPassword(password);
        const userRecord: UserRecord = {
          username,
          userRef: `user:${username}`,
          passwordHash: hash,
          role: "Developer",
          status: "active",
          entitlements: [],
          isGuest: false,
          createdAt: nowIso,
          lastLoginAt: nowIso,
        };
        userRecord.ownerId = ownerId;
        if (env.DB) {
          try {
            await env.DB.prepare(
              `INSERT INTO sellers (id, username, passwordHash, role, status, ownerId, createdAt, lastLoginAt)
               VALUES (?, ?, ?, 'Developer', 'active', ?, ?, ?)`,
            )
              .bind(crypto.randomUUID(), username.toLowerCase(), hash, ownerId, nowIso, nowIso)
              .run();
          } catch (err) {
            console.warn("[developer register D1]", err);
            return jsonResponse({ error: "Registration failed" }, 500);
          }
        }
        await saveUserRecord(env, userRecord);
        const token = crypto.randomUUID();
        await saveSessionRecord(
          env,
          token,
          { userRef: `seller:${username.toLowerCase()}`, username, role: "Developer", ownerId, kind: "panel", createdAt: nowIso },
          3600 * 24,
        );
        return jsonResponse({
          authenticated: true,
          token,
          username,
          role: "Developer",
          ownerId,
        });
      } catch (err) {
        return jsonResponse({ error: "Registration failed" }, 400);
      }
    }

    // --- Developer / Admin Authentication ---
    if ((url.pathname === "/api/admin/login" || url.pathname === "/api/developer/login") && request.method === "POST") {
      try {
        const body = (await request.json()) as { passcode?: string; username?: string; password?: string };
        const cleanPass = String(body.passcode || body.password || "").trim();
        const cleanUser = String(body.username || "").trim() || "Admin";
        let expectedPwd = "";
        let expectedToken = "";
        try { expectedPwd = adminPassword(env); } catch {}
        try { expectedToken = adminToken(env); } catch {}

        // Brute-force protection & configurable lockout
        const settings = await getSystemSettings(env);
        const maxAttempts = settings.maxLoginAttempts || 5;
        const lockoutMinutes = settings.bruteForceLockoutMinutes || 15;
        const lockoutSeconds = lockoutMinutes * 60;

        const loginIp = request.headers.get("CF-Connecting-IP") || "unknown";
        const failKey = `admin-fail:${loginIp}`;
        try {
          const fails = Number((await env.SESSIONS_KV.get(failKey)) || "0");
          if (fails >= maxAttempts) {
            return jsonResponse({
              error: `Too many failed login attempts. IP temporarily locked out for ${lockoutMinutes} minutes for security.`,
            }, 429);
          }
        } catch {}

        const recordFailure = async (): Promise<void> => {
          try {
            const fails = Number((await env.SESSIONS_KV.get(failKey)) || "0") + 1;
            await env.SESSIONS_KV.put(failKey, String(fails), { expirationTtl: lockoutSeconds });
            if (fails >= maxAttempts) {
              void logActivity(env, {
                type: "login_lockout",
                username: cleanUser,
                status: "failure",
                ip: loginIp,
                details: `IP ${loginIp} locked out after ${fails} failed login attempts (${lockoutMinutes}m lockout)`,
              }, request);
              voidWebhook(env, "login.failed", {
                title: "🔒 Brute-Force Lockout Triggered",
                description: `IP address \`${loginIp}\` has been temporarily locked out after exceeding ${maxAttempts} failed login attempts.`,
                color: 0xff4d4f,
                fields: [
                  { name: "IP Address", value: loginIp, inline: true },
                  { name: "Attempted User", value: cleanUser, inline: true },
                  { name: "Lockout Duration", value: `${lockoutMinutes} minutes`, inline: true },
                ],
                platformOnly: true,
              });
            }
          } catch {}
        };

        // Master passcode login → short-lived Super Admin session (never return ADMIN_TOKEN).
        if (cleanPass && expectedPwd && cleanPass === expectedPwd) {
          try { await env.SESSIONS_KV.delete(failKey); } catch {}
          const token = crypto.randomUUID();
          const nowIso = new Date().toISOString();
          await saveSessionRecord(
            env,
            token,
            {
              userRef: "admin:super",
              username: cleanUser || "Admin",
              role: "Super Admin",
              ownerId: null,
              kind: "admin",
              createdAt: nowIso,
            },
            ADMIN_SESSION_TTL_SECONDS,
          );
          void logActivity(env, {
            type: "admin_login",
            username: cleanUser,
            status: "success",
            details: `${cleanUser} signed in via master passkey`,
          }, request);
          return jsonResponse({
            authenticated: true,
            token,
            username: cleanUser,
            role: "Super Admin",
            ownerId: null,
            expiresIn: ADMIN_SESSION_TTL_SECONDS,
          });
        }

        // Developer credentials via sellers table
        if (cleanUser && cleanPass && env.DB) {
          try {
            const seller = await env.DB.prepare("SELECT * FROM sellers WHERE LOWER(username) = LOWER(?)").bind(cleanUser).first<Record<string, unknown>>();
            if (seller) {
              if (seller.status === "suspended") return jsonResponse({ error: "Account suspended" }, 403);
              const check = await verifyPassword(cleanPass, String(seller.passwordHash || ""));
              if (!check.ok) {
                void logActivity(env, {
                  type: "developer_login_failed",
                  username: cleanUser,
                  status: "failure",
                  details: "Failed developer login",
                }, request);
                await recordFailure();
                return jsonResponse({ error: "Invalid credentials" }, 401);
              }
              if (check.needsRehash) {
                const newHash = await hashPassword(cleanPass);
                try {
                  await env.DB.prepare("UPDATE sellers SET passwordHash = ? WHERE id = ?").bind(newHash, seller.id).run();
                } catch {}
              }
              const token = crypto.randomUUID();
              const ownerId = String(seller.ownerId);
              const nowIso = new Date().toISOString();
              try {
                await env.DB.prepare("UPDATE sellers SET lastLoginAt = ? WHERE id = ?").bind(nowIso, seller.id).run();
              } catch {}
              await saveSessionRecord(
                env,
                token,
                { userRef: `seller:${cleanUser.toLowerCase()}`, username: String(seller.username), role: "Developer", ownerId, kind: "panel", createdAt: nowIso },
                ADMIN_SESSION_TTL_SECONDS,
              );
              // The IP's failure count stays: a login to one account must not reset guesses at another.
              return jsonResponse({
                authenticated: true,
                token,
                username: String(seller.username),
                role: "Developer",
                ownerId,
                expiresIn: ADMIN_SESSION_TTL_SECONDS,
              });
            }
          } catch (err) {
            console.warn("[developer login error]", err);
          }
        }

        // User / PM credentials fallback
        if (cleanUser && cleanPass) {
          const user = await loadUserByKey(env, `user:${cleanUser.toLowerCase()}`);
          if (user) {
            if (user.status === "suspended") return jsonResponse({ error: "Account suspended" }, 403);

            const check = await verifyPassword(cleanPass, user.passwordHash || "");
            if (!check.ok) {
              void logActivity(env, {
                type: "admin_login_failed",
                username: cleanUser,
                status: "failure",
                details: "Failed admin sign in",
              }, request);
              await recordFailure();
              return jsonResponse({ error: "Invalid credentials" }, 401);
            }
            if (check.needsRehash) {
              user.passwordHash = await hashPassword(cleanPass);
              await saveUserRecord(env, user);
            }

            const role = user.role || "Developer";
            const isAdmin = ["Super Admin", "Admin", "Product Manager", "Support", "Developer", "Seller"].includes(role);
            if (!isAdmin) {
              return jsonResponse({ error: "Administrative privileges required." }, 403);
            }

            const token = crypto.randomUUID();
            const ownerId = user.ownerId || null;
            await saveSessionRecord(
              env,
              token,
              { userRef: `user:${user.username}`, username: user.username, role, ownerId, kind: "panel", createdAt: new Date().toISOString() },
              ADMIN_SESSION_TTL_SECONDS,
            );

            void logActivity(env, {
              type: "admin_login",
              username: user.username,
              status: "success",
              details: `${user.username} signed in as ${role}`,
            }, request);

            return jsonResponse({
              authenticated: true,
              token,
              username: user.username,
              role,
              ownerId,
              expiresIn: ADMIN_SESSION_TTL_SECONDS,
            });
          }
        }

        // Reseller account check
        if (cleanUser && cleanPass) {
          const resellers = await getResellers(env);
          const reseller = resellers.find((r) => r.username.toLowerCase() === cleanUser.toLowerCase());
          if (reseller) {
            const check = await verifyPassword(cleanPass, reseller.passwordHash || "");
            if (!check.ok) {
              void logActivity(env, {
                type: "reseller_login_failed",
                username: cleanUser,
                status: "failure",
                details: "Failed reseller password check",
              }, request);
              await recordFailure();
              return jsonResponse({ error: "Invalid credentials" }, 401);
            }
            if (check.needsRehash) {
              reseller.passwordHash = await hashPassword(cleanPass);
            }
            const token = crypto.randomUUID();
            const nowIso = new Date().toISOString();
            reseller.lastLoginAt = nowIso;
            await saveResellerRecord(env, reseller);

            await saveSessionRecord(
              env,
              token,
              { userRef: `reseller:${reseller.username}`, username: reseller.username, role: "Reseller", ownerId: reseller.ownerId || null, kind: "panel", createdAt: nowIso },
              ADMIN_SESSION_TTL_SECONDS,
            );

            void logActivity(env, {
              type: "reseller_login",
              username: reseller.username,
              status: "success",
              details: `Reseller ${reseller.username} signed in (Credits: ${reseller.balanceCredits})`,
            }, request);

            return jsonResponse({
              authenticated: true,
              token,
              username: reseller.username,
              role: "Reseller",
              ownerId: reseller.ownerId || null,
              balanceCredits: reseller.balanceCredits,
              allowedProductIds: reseller.allowedProductIds,
              expiresIn: ADMIN_SESSION_TTL_SECONDS,
            });
          }
        }

        await recordFailure();
        return jsonResponse({ error: "Invalid username or password." }, 401);
      } catch (err) {
        console.error("[admin login error]", err);
        return jsonResponse({ error: "Internal Server Error" }, 500);
      }
    }

    // --- Admin & Developer API Suite (Requires Role Authorization) ---
    if (url.pathname.startsWith("/api/admin/") || url.pathname.startsWith("/api/developer/")) {
      try {
        const authCtx = await getAuthContext(request, env);
        if (!authCtx.isAuthed) {
          return jsonResponse({ error: "Unauthorized access" }, 401);
        }
        const policy = checkRoutePolicy(authCtx, request.method, url.pathname);
        if (!policy.ok) return jsonResponse({ error: policy.error }, policy.status);
        if (!(await canAccessResource(env, authCtx, url.pathname))) {
          return jsonResponse({ error: "Not found" }, 404);
        }

      // --- Admin Identity ---
      if (url.pathname === "/api/admin/me" && request.method === "GET") {
        return jsonResponse({
          username: authCtx.username,
          role: authCtx.role,
          ownerId: authCtx.ownerId || null,
          authenticated: true,
        });
      }

      // --- Developer Password Change ---
      if ((url.pathname === "/api/developer/change-password" || url.pathname === "/api/admin/change-password") && request.method === "POST") {
        try {
          const body = (await request.json()) as { oldPassword?: string; currentPassword?: string; newPassword?: string };
          const oldPassword = String(body.oldPassword || body.currentPassword || "").trim();
          const newPassword = String(body.newPassword || "").trim();

          if (!oldPassword) return jsonResponse({ error: "Current password is required." }, 400);
          if (!newPassword || newPassword.length < 8) return jsonResponse({ error: "New password must be at least 8 characters long." }, 400);
          if (newPassword.length > 128) return jsonResponse({ error: "New password cannot exceed 128 characters." }, 400);

          let updated = false;

          if (authCtx.role === "Reseller") {
            const reseller = (await getResellers(env)).find((r) => r.username.toLowerCase() === authCtx.username.toLowerCase());
            if (!reseller) return jsonResponse({ error: "Account not found." }, 404);
            if (!(await verifyPassword(oldPassword, reseller.passwordHash)).ok) {
              return jsonResponse({ error: "Incorrect current password." }, 400);
            }
            await saveResellerRecord(env, { ...reseller, passwordHash: await hashPassword(newPassword) });
            updated = true;
          }

          // Check sellers table for developer account
          if (env.DB && !updated && !isSuperAdmin(authCtx)) {
            try {
              const seller = await env.DB.prepare(
                "SELECT * FROM sellers WHERE LOWER(username) = LOWER(?)"
              ).bind(authCtx.username).first<Record<string, unknown>>();

              if (seller) {
                const check = await verifyPassword(oldPassword, String(seller.passwordHash || ""));
                if (!check.ok) {
                  return jsonResponse({ error: "Incorrect current password." }, 400);
                }
                const newHash = await hashPassword(newPassword);
                await env.DB.prepare("UPDATE sellers SET passwordHash = ? WHERE id = ?")
                  .bind(newHash, seller.id)
                  .run();
                // Registration also creates a users row; keep both hashes in step.
                const twin = await loadUserByKey(env, `user:${authCtx.username.toLowerCase()}`);
                if (twin && (twin.ownerId ? twin.ownerId === authCtx.ownerId : twin.role === "Developer")) {
                  twin.ownerId = authCtx.ownerId;
                  twin.passwordHash = newHash;
                  await saveUserRecord(env, twin);
                }
                updated = true;
              }
            } catch (err) {
              console.warn("[developer change-password sellers error]", err);
            }
          }

          // Check users table if account not in sellers table
          if (!updated && !isSuperAdmin(authCtx)) {
            const user = await loadUserByKey(env, `user:${authCtx.username.toLowerCase()}`);
            if (user) {
              const check = await verifyPassword(oldPassword, user.passwordHash || "");
              if (!check.ok) {
                return jsonResponse({ error: "Incorrect current password." }, 400);
              }
              user.passwordHash = await hashPassword(newPassword);
              await saveUserRecord(env, user);
              updated = true;
            }
          }

          if (!updated && authCtx.role === "Super Admin") {
            return jsonResponse({ error: "Master Admin password is configured via Cloudflare environment variables (ADMIN_PASSWORD)." }, 400);
          }

          if (!updated) {
            return jsonResponse({ error: "Account not found." }, 404);
          }
          await killUserSessions(env, authCtx.username, readBearerToken(request));

          void logActivity(env, {
            type: "password_changed",
            username: authCtx.username,
            status: "success",
            details: `Password changed for account: ${authCtx.username}`,
          }, request);

          return jsonResponse({ ok: true, message: "Password updated successfully." });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to change password." }, 500);
        }
      }

      // --- Developer API Keys & Agent Access ---
      if (url.pathname === "/api/admin/apikeys" && request.method === "GET") {
        try {
          await ensureD1ProductColumns(env);
          if (!env.DB) {
            return jsonResponse({ keys: [] });
          }
          let query = "SELECT id, name, keyPrefix, username, role, ownerId, status, lastUsedAt, createdAt FROM api_keys";
          const params: unknown[] = [];
          if (!isSuperAdmin(authCtx)) {
            query += " WHERE ownerId = ?";
            params.push(authCtx.ownerId || "");
          }
          query += " ORDER BY createdAt DESC";
          const stmt = env.DB.prepare(query);
          const { results } = params.length > 0 ? await stmt.bind(...params).all<Record<string, unknown>>() : await stmt.all<Record<string, unknown>>();
          return jsonResponse({ keys: results || [] });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to list API keys" }, 500);
        }
      }

      if (url.pathname === "/api/admin/apikeys" && request.method === "POST") {
        try {
          await ensureD1ProductColumns(env);
          const body = (await request.json().catch(() => ({}))) as { name?: string };
          const name = String(body.name || "Default API Key").trim().slice(0, 64) || "Default API Key";

          const randBytes = new Uint8Array(16);
          crypto.getRandomValues(randBytes);
          const hex = Array.from(randBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
          const rawKey = `opela_live_${hex}`;
          const lookupPrefix = rawKey.slice(0, 16);
          const keyPrefix = `opela_live_${hex.slice(0, 6)}...`;
          const keyHash = await hashApiKey(rawKey);
          const id = `apk_${crypto.randomUUID()}`;
          const nowIso = new Date().toISOString();

          const record = {
            id,
            name,
            username: authCtx.username,
            role: authCtx.role || "Developer",
            ownerId: authCtx.ownerId || null,
            status: "active",
            keyHash,
            createdAt: nowIso,
          };

          if (env.DB) {
            await env.DB.prepare(
              "INSERT INTO api_keys (id, name, keyHash, keyPrefix, username, role, ownerId, status, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ).bind(id, name, keyHash, lookupPrefix, authCtx.username, authCtx.role || "Developer", authCtx.ownerId || null, "active", nowIso).run();
          }

          try {
            await env.CATALOG_KV.put(
              `api_key_prefix:${lookupPrefix}`,
              JSON.stringify(record),
              { expirationTtl: 86400 * 30 },
            );
          } catch {}

          void logActivity(env, {
            type: "api_key_created",
            username: authCtx.username,
            status: "success",
            details: `Created API key: ${name} (${keyPrefix})`,
          }, request);

          return jsonResponse({
            ok: true,
            apiKey: {
              id,
              name,
              key: rawKey,
              keyPrefix,
              role: authCtx.role,
              ownerId: authCtx.ownerId,
              createdAt: nowIso,
            },
          }, 201);
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to create API key" }, 500);
        }
      }

      if (url.pathname.startsWith("/api/admin/apikeys/") && request.method === "DELETE") {
        try {
          await ensureD1ProductColumns(env);
          const keyId = url.pathname.slice("/api/admin/apikeys/".length);
          if (!keyId) return jsonResponse({ error: "Missing API key ID" }, 400);

          if (env.DB) {
            const keyRow = await env.DB.prepare("SELECT * FROM api_keys WHERE id = ?").bind(keyId).first<Record<string, unknown>>();
            if (!keyRow) return jsonResponse({ error: "API key not found" }, 404);

            if (!isSuperAdmin(authCtx)) {
              const isOwner = Boolean(authCtx.ownerId) && keyRow.ownerId === authCtx.ownerId;
              if (!isOwner) return jsonResponse({ error: "Unauthorized to delete this key" }, 403);
            }

            await env.DB.prepare("DELETE FROM api_keys WHERE id = ?").bind(keyId).run();
            try {
              if (keyRow.keyPrefix) await env.CATALOG_KV.delete(`api_key_prefix:${String(keyRow.keyPrefix)}`);
              if (keyRow.keyHash) await env.CATALOG_KV.delete(`api_key_hash:${String(keyRow.keyHash)}`);
            } catch {}
          }

          void logActivity(env, {
            type: "api_key_deleted",
            username: authCtx.username,
            status: "success",
            details: `Deleted API key ${keyId}`,
          }, request);

          return jsonResponse({ ok: true });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to delete API key" }, 500);
        }
      }

      // --- 1. Dashboard Overview & Analytics ---
      if (url.pathname === "/api/admin/stats" && request.method === "GET") {
        try {
          const products = await getProducts(env, authCtx.ownerId);
          const users = await listAllUsers(env, authCtx.ownerId);
          const licenseKeys = await listAllLicenseKeys(env, authCtx.ownerId);
          const tenantProductIds = await getTenantProductIds(env, authCtx);
          let totalFiles = 0;
          if (tenantProductIds === null) {
            totalFiles = (await safeKvList(env.CATALOG_KV, { prefix: "file_meta:" })).keys.length;
          } else {
            for (const pid of [...new Set(tenantProductIds)]) {
              totalFiles += (await safeKvList(env.CATALOG_KV, { prefix: `file_meta:${pid}:` })).keys.length;
            }
          }

          let recentActivities: ActivityLog[] = [];
          if (env.DB) {
            try {
              let query = "SELECT * FROM activity_logs";
              const params: unknown[] = [];
              if (tenantProductIds !== null) {
                if (tenantProductIds.length === 0) {
                  query += " WHERE 0=1";
                } else {
                  const ph = tenantProductIds.map(() => "?").join(",");
                  query += ` WHERE productId IN (${ph})`;
                  params.push(...tenantProductIds);
                }
              }
              query += " ORDER BY timestamp DESC LIMIT 50";
              const stmt = env.DB.prepare(query);
              const { results } = params.length > 0
                ? await stmt.bind(...params).all<Record<string, unknown>>()
                : await stmt.all<Record<string, unknown>>();
              if (results && results.length > 0) {
                recentActivities = results.map((r) => ({
                  id: String(r.id),
                  type: String(r.type),
                  username: r.username ? String(r.username) : null,
                  productId: r.productId ? String(r.productId) : null,
                  status: (r.status as ActivityLog["status"]) || "info",
                  details: String(r.details || ""),
                  ip: r.ip ? String(r.ip) : null,
                  userAgent: r.userAgent ? String(r.userAgent) : null,
                  timestamp: String(r.timestamp),
                }));
              }
            } catch (err) {
              console.warn("[stats activity D1 error]", err);
            }
          }

          const usedKeysList = licenseKeys.filter((k) => k.status !== "unused" || Boolean(k.deviceHwid) || Boolean(k.activatedAt) || (typeof k.usedCount === "number" && k.usedCount > 0));
          const activeKeysCount = licenseKeys.filter((k) => k.status === "active").length;
          const unusedKeysCount = licenseKeys.filter((k) => k.status === "unused" && !k.deviceHwid && !k.activatedAt && (!k.usedCount || k.usedCount === 0)).length;
          const revokedKeysCount = licenseKeys.filter((k) => k.status === "revoked").length;

          // Daily activity chart data (last 7 days)
          const daysMap: Record<string, { logins: number; activations: number; downloads: number }> = {};
          const now = new Date();
          for (let i = 6; i >= 0; i--) {
            const d = new Date(now.getTime() - i * 86400 * 1000);
            const key = d.toISOString().split("T")[0];
            daysMap[key] = { logins: 0, activations: 0, downloads: 0 };
          }

          // Counted in SQL: recentActivities is capped, so it can miss most of a busy week.
          if (env.DB && (tenantProductIds === null || tenantProductIds.length > 0)) {
            try {
              const params: unknown[] = [Object.keys(daysMap)[0]];
              let dailySql = `SELECT substr(timestamp, 1, 10) AS day,
                  SUM(type LIKE '%login%') AS logins,
                  SUM(type LIKE '%key_activated%') AS activations,
                  SUM(type LIKE '%download%') AS downloads
                FROM activity_logs WHERE timestamp >= ?`;
              if (tenantProductIds !== null) {
                dailySql += ` AND productId IN (${tenantProductIds.map(() => "?").join(",")})`;
                params.push(...tenantProductIds);
              }
              const { results } = await env.DB.prepare(`${dailySql} GROUP BY day`).bind(...params)
                .all<{ day: string; logins: number; activations: number; downloads: number }>();
              for (const row of results || []) {
                if (!daysMap[row.day]) continue;
                daysMap[row.day] = {
                  logins: Number(row.logins) || 0,
                  activations: Number(row.activations) || 0,
                  downloads: Number(row.downloads) || 0,
                };
              }
            } catch (err) {
              console.warn("[stats daily activity D1 error]", err);
            }
          }

          let onlineSessionsCount = 0;
          if (env.DB) {
            try {
              const scope = buildTenantSessionWhere(tenantProductIds);
              const activeRes = await env.DB.prepare(
                `SELECT COUNT(*) as count FROM sessions
                 WHERE datetime(lastHeartbeatAt) >= datetime('now', '-300 seconds')
                   AND (${scope.sql})`,
              ).bind(...scope.params).first<{ count: number }>();
              onlineSessionsCount = Number(activeRes?.count) || 0;
            } catch {}
          }

          let totalRequests24h = 0;
          let failedRequests24h = 0;
          if (env.DB) {
            try {
              let reqSql = `SELECT COUNT(*) as total, SUM(CASE WHEN status = 'failure' THEN 1 ELSE 0 END) as failures
                FROM activity_logs WHERE datetime(timestamp) >= datetime('now', '-24 hours')`;
              const reqParams: unknown[] = [];
              if (tenantProductIds !== null) {
                if (tenantProductIds.length === 0) {
                  reqSql += " AND 0=1";
                } else {
                  const ph = tenantProductIds.map(() => "?").join(",");
                  reqSql += ` AND productId IN (${ph})`;
                  reqParams.push(...tenantProductIds);
                }
              }
              const reqRes = await env.DB.prepare(reqSql).bind(...reqParams).first<{ total: number; failures: number }>();
              totalRequests24h = Number(reqRes?.total) || 0;
              failedRequests24h = Number(reqRes?.failures) || 0;
            } catch {}
          }

          const successfulRequests24h = Math.max(0, totalRequests24h - failedRequests24h);
          const errorRatePercent = totalRequests24h > 0
            ? Math.round((failedRequests24h / totalRequests24h) * 1000) / 10
            : 0.0;

          return jsonResponse({
            overview: {
              totalProducts: products.length,
              activeProducts: products.filter((p) => !p.isPaused).length,
              pausedProducts: products.filter((p) => p.isPaused).length,
              totalUsers: usedKeysList.length,
              totalKeys: licenseKeys.length,
              activeKeys: activeKeysCount,
              unusedKeys: unusedKeysCount,
              revokedKeys: revokedKeysCount,
              totalFiles,
              onlineSessionsCount,
              totalRequests24h,
              successfulRequests24h,
              failedRequests24h,
              errorRatePercent,
            },
            chartData: Object.entries(daysMap).map(([date, counts]) => ({
              date,
              ...counts,
            })),
            recentActivities: Array.isArray(recentActivities) ? recentActivities.slice(0, 15) : [],
          });
        } catch (err) {
          console.error("[admin stats error]", err);
          return jsonResponse({
            overview: {
              totalProducts: 0,
              activeProducts: 0,
              pausedProducts: 0,
              totalUsers: 0,
              totalKeys: 0,
              activeKeys: 0,
              unusedKeys: 0,
              revokedKeys: 0,
              totalFiles: 0,
            },
            chartData: [],
            recentActivities: [],
          });
        }
      }

      // --- 2. Products Management ---
      if (url.pathname === "/api/admin/products" && request.method === "GET") {
        try {
          const products = await getProducts(env, authCtx.ownerId);
          // Enrich products with safe file counting
          const enriched = await Promise.all(
            products.map(async (p) => {
              const files = await safeKvList(env.CATALOG_KV, { prefix: `file_meta:${p.id}:` });
              return {
                ...toPublicProduct(p),
                fileCount: files.keys.length,
              };
            }),
          );
          return jsonResponse(enriched);
        } catch (err) {
          console.error("[admin products error]", err);
          const fallbackProducts = await getProducts(env, authCtx.ownerId);
          return jsonResponse(fallbackProducts.map((p) => ({ ...toPublicProduct(p), fileCount: 0 })));
        }
      }

      if (url.pathname === "/api/admin/products" && request.method === "POST") {
        try {
          const body = (await request.json()) as Partial<CatalogProduct>;
          const allProducts = await getProducts(env);
          const normalized = normalizeProduct(body, allProducts.length);
          const byId = allProducts.findIndex((item) => item.id === normalized.id);
          const idx = byId >= 0 ? byId : allProducts.findIndex((item) => item.slug === normalized.slug);
          // Lookups accept id or slug, so neither may collide with another product's.
          const taken = allProducts.some((item, i) => i !== idx
            && [normalized.id, normalized.slug].some((v) => v === item.id || v === item.slug));
          if (taken) return jsonResponse({ error: "Product ID or slug is already in use." }, 409);
          if (idx < 0 && !/^[a-zA-Z0-9_-]{1,64}$/.test(normalized.id)) {
            return jsonResponse({ error: "Product ID can only contain letters, numbers, underscores, and hyphens." }, 400);
          }
          const isEdit = idx >= 0;

          if (isEdit) {
            const prev = allProducts[idx];
            if (!canAccessOwner(authCtx, prev.ownerId)) {
              return jsonResponse({ error: "Access denied. Product belongs to another account." }, 403);
            }
            const now = new Date();
            const nowIso = now.toISOString();
            if (!prev.isPaused && normalized.isPaused) {
              normalized.pausedAt = nowIso;
            } else if (prev.isPaused && !normalized.isPaused) {
              if (prev.pausedAt) {
                const pausedAtMs = Date.parse(prev.pausedAt);
                if (!Number.isNaN(pausedAtMs)) {
                  const durationMs = Math.max(0, now.getTime() - pausedAtMs);
                  if (durationMs > 0) {
                    await compensatePausedProductKeys(env, prev.id, prev.slug, durationMs, pausedAtMs);
                  }
                }
              }
              normalized.pausedAt = null;
            } else if (prev.isPaused && normalized.isPaused) {
              normalized.pausedAt = prev.pausedAt || nowIso;
            }
            allProducts[idx] = {
              ...allProducts[idx],
              ...normalized,
              id: allProducts[idx].id,
              ownerId: allProducts[idx].ownerId || authCtx.ownerId || normalized.ownerId || newOwnerId(),
              updatedAt: nowIso,
            };
          } else {
            if (normalized.isPaused) {
              normalized.pausedAt = new Date().toISOString();
            }
            normalized.ownerId = authCtx.ownerId || normalized.ownerId || newOwnerId();
            allProducts.push(normalized);
          }
          await saveProducts(env, [allProducts[isEdit ? idx : allProducts.length - 1]]);

          void logActivity(env, {
            type: isEdit ? "product_updated" : "product_created",
            username: authCtx.username,
            productId: normalized.id,
            status: "success",
            details: `${isEdit ? "Updated" : "Created"} product: ${normalized.name}`,
          }, request);

          const myProducts = await getProducts(env, authCtx.ownerId);
          return jsonResponse(myProducts.map(toPublicProduct));
        } catch {
          return jsonResponse({ error: "Failed to save product" }, 400);
        }
      }

      const productDetailMatch = url.pathname.match(/^\/api\/admin\/products\/([^/]+)$/);
      if (productDetailMatch && request.method === "GET") {
        try {
          const pId = decodeURIComponent(productDetailMatch[1]);
          const products = await getProducts(env, authCtx.ownerId);
          const target = products.find((item) => item.id === pId || item.slug === pId);
          if (!target) return jsonResponse({ error: "Product not found" }, 404);

          // Prefer D1 blob metadata (source of truth); fall back to KV mirrors.
          let files: unknown[] = [];
          try {
            files = await listProductFileRecords(env, target.id);
          } catch (d1Err) {
            console.warn("[admin product detail] D1 file list failed, trying KV", d1Err);
            const filesList = await safeKvList(env.CATALOG_KV, { prefix: `file_meta:${target.id}:` });
            files = (
              await Promise.all(
                filesList.keys.map(async (k) => {
                  try {
                    return await env.CATALOG_KV.get(k.name, "json");
                  } catch {
                    return null;
                  }
                }),
              )
            ).filter(Boolean);
          }

          const versionsList = await safeKvList(env.CATALOG_KV, { prefix: `version:${target.id}:` });
          const versions = (
            await Promise.all(
              versionsList.keys.map(async (k) => {
                try {
                  return await env.CATALOG_KV.get(k.name, "json");
                } catch {
                  return null;
                }
              }),
            )
          ).filter(Boolean);

          let manifest = null;
          try {
            manifest = await getProductManifest(env, target.id);
          } catch (manifestErr) {
            console.warn("[admin product detail] manifest load failed", manifestErr);
          }

          return jsonResponse({
            product: toPublicProduct(target),
            files,
            versions,
            runtime: manifest,
          });
        } catch (err) {
          console.error("[admin product detail error]", err);
          return jsonResponse({ error: "Failed to load product details" }, 500);
        }
      }

      const pauseMatch = url.pathname.match(/^\/api\/admin\/products\/([^/]+)\/pause$/);
      if (pauseMatch && request.method === "POST") {
        const pId = decodeURIComponent(pauseMatch[1]);
        const products = await getProducts(env);
        const target = products.find((item) => item.id === pId || item.slug === pId);
        if (!target) return jsonResponse({ error: "Product not found" }, 404);

        const willPause = !target.isPaused;
        const now = new Date();
        const nowIso = now.toISOString();

        if (willPause) {
          target.isPaused = true;
          target.pausedAt = nowIso;
          target.updatedAt = nowIso;
        } else {
          target.isPaused = false;
          if (target.pausedAt) {
            const pausedAtMs = Date.parse(target.pausedAt);
            if (!Number.isNaN(pausedAtMs)) {
              const durationMs = Math.max(0, now.getTime() - pausedAtMs);
              if (durationMs > 0) {
                await compensatePausedProductKeys(env, target.id, target.slug, durationMs, pausedAtMs);
              }
            }
          }
          target.pausedAt = null;
          target.updatedAt = nowIso;
        }
        await saveProducts(env, [target]);

        void logActivity(env, {
          type: "product_status_toggled",
          username: authCtx.username,
          productId: target.id,
          status: "success",
          details: `Product ${target.name} ${target.isPaused ? "Paused" : "Activated"}${!target.isPaused ? " (Keys compensated)" : ""}`,
        }, request);

        const visible = isSuperAdmin(authCtx) ? products : products.filter((p) => p.ownerId === authCtx.ownerId);
        return jsonResponse(visible.map(toPublicProduct));
      }

      const steamCheckMatch = url.pathname.match(/^\/api\/admin\/products\/([^/]+)\/check-steam$/);
      if (steamCheckMatch && request.method === "POST") {
        const pId = decodeURIComponent(steamCheckMatch[1]);
        const products = await getProducts(env);
        const target = products.find((item) => item.id === pId || item.slug === pId);
        if (!target) return jsonResponse({ error: "Product not found" }, 404);

        const result = await checkSteamUpdateForProduct(env, target);
        if (result.updated || (!result.oldBuildId && result.newBuildId)) {
          await saveProducts(env, [target]);
        }

        return jsonResponse({
          product: toPublicProduct(target),
          ...result,
        });
      }

      const productDelMatch = url.pathname.match(/^\/api\/admin\/products\/([^/]+)$/);
      if (productDelMatch && request.method === "DELETE") {
        const pId = decodeURIComponent(productDelMatch[1]);
        const target = await findProductForAuth(env, authCtx, pId);
        try {
          assertProductAccess(authCtx, target);
        } catch (err) {
          const safe = safeClientError(err);
          return jsonResponse({ error: safe.error }, safe.status);
        }

        await deleteProduct(env, target!.id);

        void logActivity(env, {
          type: "product_deleted",
          username: authCtx.username,
          productId: target!.id,
          status: "warning",
          details: `Deleted product: ${target!.name}`,
        }, request);

        const updated = await getProducts(env, isSuperAdmin(authCtx) ? null : authCtx.ownerId);
        return jsonResponse(updated.map(toPublicProduct));
      }

      // --- 3. Product Files / Builds ---
      const filesListMatch = url.pathname.match(/^\/api\/admin\/products\/([^/]+)\/files$/);
      if (filesListMatch && request.method === "GET") {
        try {
          const pId = decodeURIComponent(filesListMatch[1]);
          const product = await findProductForAuth(env, authCtx, pId);
          assertProductAccess(authCtx, product);
          const files = await listProductFileRecords(env, product!.id);
          return jsonResponse(files);
        } catch (err) {
          const safe = safeClientError(err);
          if (safe.status === 403 || safe.status === 404) return jsonResponse({ error: safe.error }, safe.status);
          return jsonResponse([]);
        }
      }

      if (filesListMatch && request.method === "POST") {
        try {
          const pId = decodeURIComponent(filesListMatch[1]);
          const product = await findProductForAuth(env, authCtx, pId);
          assertProductAccess(authCtx, product);
          if (!product!.features?.customFiles) {
            return jsonResponse({ error: "Custom files are disabled for this product. Enable the Custom files feature first." }, 400);
          }
          const body = (await request.json()) as {
            fileName: string;
            fileType: 'Executable' | 'Dependency' | 'Config';
            version?: string;
            status?: 'active' | 'draft' | 'deprecated';
            dataBase64: string;
          };

          if (!body.fileName || !body.dataBase64) {
            return jsonResponse({ error: "fileName and dataBase64 are required" }, 400);
          }

          const settings = await getSystemSettings(env);
          const allowedExts = settings.allowedUploadExtensions || DEFAULT_SETTINGS.allowedUploadExtensions;
          if (!fileExtensionAllowed(body.fileName, allowedExts)) {
            return jsonResponse({ error: `File extension not allowed. Allowed: ${allowedExts.join(", ")}` }, 400);
          }

          const fileId = crypto.randomUUID();
          const cleanedB64 = String(body.dataBase64).replace(/\s+/g, "");
          let buf: Uint8Array;
          try {
            buf = base64ToBytes(cleanedB64);
          } catch {
            return jsonResponse({ error: "Invalid base64 file payload." }, 400);
          }
          const sizeBytes = buf.byteLength;

          const maxBytes = Math.min((settings.maxUploadSizeMb || 25) * 1024 * 1024, MAX_D1_FILE_BYTES);
          if (sizeBytes > maxBytes) {
            return jsonResponse({
              error: `File exceeds the ${(maxBytes / 1_000_000).toFixed(1)} MB storage limit. Host larger files yourself and set the product's download URL.`,
            }, 413);
          }
          if (sizeBytes <= 0) {
            return jsonResponse({ error: "Uploaded file is empty." }, 400);
          }

          const hashBuf = await crypto.subtle.digest("SHA-256", buf);
          const sha256 = Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");

          const now = new Date().toISOString();
          const productId = product!.id;
          const fileRecord: ProductFileRecord = {
            fileId,
            productId,
            fileName: body.fileName.trim(),
            fileType: body.fileType || "Executable",
            version: body.version || "1.0.0",
            sizeBytes,
            sha256,
            status: body.status || "active",
            uploadedAt: now,
            updatedAt: now,
            downloadCount: 0,
          };

          // D1 primary storage (avoids Cloudflare free KV write caps).
          await saveProductFileBlob(env, fileRecord, cleanedB64);

          void logActivity(env, {
            type: "file_uploaded",
            username: authCtx.username,
            productId,
            status: "success",
            details: `Uploaded ${fileRecord.fileName} (${fileRecord.fileType} v${fileRecord.version})`,
          }, request);

          return jsonResponse(fileRecord);
        } catch (err) {
          console.error("[admin file upload]", err);
          const safe = safeClientError(err);
          return jsonResponse({ error: safe.error }, safe.status);
        }
      }

      const fileDownloadMatch = url.pathname.match(/^\/api\/admin\/products\/([^/]+)\/files\/([^/]+)\/download$/);
      if (fileDownloadMatch && request.method === "GET") {
        try {
          const pId = decodeURIComponent(fileDownloadMatch[1]);
          const fileId = decodeURIComponent(fileDownloadMatch[2]);
          const product = await findProductForAuth(env, authCtx, pId);
          assertProductAccess(authCtx, product);

          const meta = await getProductFileRecord(env, product!.id, fileId);
          if (!meta) return jsonResponse({ error: "File not found" }, 404);

          const data = await getProductFileBlobBase64(env, product!.id, fileId);
          if (!data) return jsonResponse({ error: "File data empty or missing" }, 404);

          const buf = base64ToBytes(data);

          return new Response(buf, {
            headers: {
              "Content-Type": "application/octet-stream",
              "Content-Disposition": `attachment; filename="${meta.fileName}"`,
              "Content-Length": String(buf.length),
              ...corsHeaders(request),
            },
          });
        } catch (err) {
          const safe = safeClientError(err);
          return jsonResponse({ error: safe.error }, safe.status);
        }
      }

      const fileDeleteMatch = url.pathname.match(/^\/api\/admin\/products\/([^/]+)\/files\/([^/]+)$/);
      if (fileDeleteMatch && request.method === "DELETE") {
        try {
          const pId = decodeURIComponent(fileDeleteMatch[1]);
          const fileId = decodeURIComponent(fileDeleteMatch[2]);
          const product = await findProductForAuth(env, authCtx, pId);
          assertProductAccess(authCtx, product);

          await deleteProductFileBlob(env, product!.id, fileId);

          void logActivity(env, {
            type: "file_deleted",
            username: authCtx.username,
            productId: product!.id,
            status: "info",
            details: `Deleted file ID ${fileId} for ${product!.id}`,
          }, request);

          return jsonResponse({ ok: true });
        } catch (err) {
          const safe = safeClientError(err);
          return jsonResponse({ error: safe.error }, safe.status);
        }
      }

      // --- 4. Product Versions / Releases ---
      const versionListMatch = url.pathname.match(/^\/api\/admin\/products\/([^/]+)\/versions$/);
      if (versionListMatch && request.method === "GET") {
        try {
          const pId = decodeURIComponent(versionListMatch[1]);
          const list = await safeKvList(env.CATALOG_KV, { prefix: `version:${pId}:` });
          const versions = await Promise.all(
            list.keys.map(async (k) => {
              try {
                return await env.CATALOG_KV.get(k.name, "json");
              } catch {
                return null;
              }
            }),
          );
          return jsonResponse(versions.filter(Boolean));
        } catch {
          return jsonResponse([]);
        }
      }

      if (versionListMatch && request.method === "POST") {
        try {
          const pId = decodeURIComponent(versionListMatch[1]);
          const body = (await request.json()) as Partial<ProductVersionRecord>;
          if (!body.version) return jsonResponse({ error: "version is required" }, 400);

          const now = new Date().toISOString();
          const versionRecord: ProductVersionRecord = {
            productId: pId,
            version: body.version.trim(),
            releaseDate: body.releaseDate || now,
            status: body.status || "Published",
            releaseNotes: body.releaseNotes || "",
            executable: body.executable || `${pId}.exe`,
            dependencies: body.dependencies || [],
            minSupportedVersion: body.minSupportedVersion || "1.0.0",
            downloadUrl: body.downloadUrl || `/api/download/${pId}/${body.executable || `${pId}.exe`}`,
            sha256: body.sha256 || "",
            sizeBytes: body.sizeBytes || 0,
            isCurrent: body.isCurrent !== false,
            createdAt: now,
          };

          await env.CATALOG_KV.put(`version:${pId}:${versionRecord.version}`, JSON.stringify(versionRecord));

          // If current release, sync directly with manifest and catalog product version
          if (versionRecord.isCurrent) {
            await saveProductManifest(env, pId, {
              productId: pId,
              version: versionRecord.version,
              executable: versionRecord.executable,
              dependencies: versionRecord.dependencies,
              downloadUrl: versionRecord.downloadUrl,
              sha256: versionRecord.sha256,
              sizeBytes: versionRecord.sizeBytes,
              updatedAt: now,
            });

            const products = await getProducts(env);
            const target = products.find((p) => p.id === pId);
            if (target) {
              target.version = versionRecord.version;
              target.lastUpdate = "Just now";
              target.updatedAt = now;
              await saveProducts(env, [target]);
            }
          }

          void logActivity(env, {
            type: "version_created",
            username: authCtx.username,
            productId: pId,
            status: "success",
            details: `Created release v${versionRecord.version} (${versionRecord.status}) for ${pId}`,
          }, request);

          return jsonResponse(versionRecord);
        } catch {
          return jsonResponse({ error: "Failed to create version release" }, 400);
        }
      }

      const rollbackMatch = url.pathname.match(/^\/api\/admin\/products\/([^/]+)\/versions\/([^/]+)\/rollback$/);
      if (rollbackMatch && request.method === "POST") {
        const pId = decodeURIComponent(rollbackMatch[1]);
        const targetVer = decodeURIComponent(rollbackMatch[2]);

        const record = await env.CATALOG_KV.get(`version:${pId}:${targetVer}`, "json") as ProductVersionRecord | null;
        if (!record) return jsonResponse({ error: "Target version not found" }, 404);

        record.status = "Published";
        record.isCurrent = true;
        await env.CATALOG_KV.put(`version:${pId}:${targetVer}`, JSON.stringify(record));

        await saveProductManifest(env, pId, {
          productId: pId,
          version: record.version,
          executable: record.executable,
          dependencies: record.dependencies,
          downloadUrl: record.downloadUrl,
          sha256: record.sha256,
          sizeBytes: record.sizeBytes,
          updatedAt: new Date().toISOString(),
        });

        const products = await getProducts(env);
        const p = products.find((x) => x.id === pId);
        if (p) {
          p.version = record.version;
          p.lastUpdate = "Rolled back";
          await saveProducts(env, [p]);
        }

        void logActivity(env, {
          type: "version_rollback",
          username: authCtx.username,
          productId: pId,
          status: "warning",
          details: `Rolled back ${pId} to v${record.version}`,
        }, request);

        return jsonResponse(record);
      }

      // --- 5. Product Runtime / Launch Configuration ---
      const runtimeMatch = url.pathname.match(/^\/api\/admin\/products\/([^/]+)\/runtime$/);
      if (runtimeMatch && request.method === "GET") {
        const pId = decodeURIComponent(runtimeMatch[1]);
        const manifest = (await getProductManifest(env, pId)) || {
          productId: pId,
          version: "1.0.0",
          executable: `${pId}.exe`,
          dependencies: [],
          launchArguments: "",
          isEnabled: true,
        };
        return jsonResponse(manifest);
      }

      if (runtimeMatch && request.method === "POST") {
        const pId = decodeURIComponent(runtimeMatch[1]);
        const product = await findProductForAuth(env, authCtx, pId);
        try {
          assertProductAccess(authCtx, product);
        } catch (err) {
          const safe = safeClientError(err);
          return jsonResponse({ error: safe.error }, safe.status);
        }
        if (!product!.features?.customFiles) {
          return jsonResponse({ error: "Custom files are disabled for this product. Enable the Custom files feature first." }, 400);
        }
        const body = (await request.json()) as ManifestRecord;
        const now = new Date().toISOString();
        const updated = {
          ...body,
          productId: product!.id,
          updatedAt: now,
        };
        await saveProductManifest(env, product!.id, updated);

        void logActivity(env, {
          type: "runtime_configured",
          username: authCtx.username,
          productId: pId,
          status: "success",
          details: `Updated launch configuration for ${pId}`,
        }, request);

        return jsonResponse(updated);
      }

      // --- 6. Keys & License Management ---
      if (url.pathname === "/api/admin/keys" && request.method === "GET") {
        try {
          const pIdFilter = url.searchParams.get("productId");
          const statusFilter = url.searchParams.get("status");
          const search = (url.searchParams.get("search") || "").toUpperCase();

          const allKeys = await listAllLicenseKeys(env, authCtx.ownerId);

          let filtered = allKeys;
          if (pIdFilter && pIdFilter !== "all") {
            filtered = filtered.filter((k) => k.productId === pIdFilter || k.productId === "*");
          }
          if (statusFilter && statusFilter !== "all") {
            filtered = filtered.filter((k) => k.status === statusFilter);
          }
          const typeFilter = url.searchParams.get("keyType") || url.searchParams.get("type");
          if (typeFilter && typeFilter !== "all") {
            filtered = filtered.filter((k) => k.keyType === typeFilter);
          }
          if (search) {
            filtered = filtered.filter((k) => k.key.includes(search) || (k.usedBy && k.usedBy.toUpperCase().includes(search)));
          }

          const products = await getProducts(env, authCtx.ownerId);
          const prodMap = new Map(products.map((p) => [p.id, p]));
          const nowMs = Date.now();

          const enriched = filtered.map((k) => {
            const prod = prodMap.get(k.productId) || products.find((p) => p.slug === k.productId);
            const isPaused = Boolean(prod && prod.isPaused);
            let effectiveExpiresAt = k.expiresAt;
            if (isPaused && prod?.pausedAt && !isLifetimeExpiry(effectiveExpiresAt) && effectiveExpiresAt) {
              const pausedAtMs = Date.parse(prod.pausedAt);
              if (!Number.isNaN(pausedAtMs)) {
                const pauseElapsed = Math.max(0, nowMs - pausedAtMs);
                const origMs = Date.parse(effectiveExpiresAt);
                if (!Number.isNaN(origMs)) {
                  effectiveExpiresAt = new Date(origMs + pauseElapsed).toISOString();
                }
              }
            }
            return {
              ...k,
              isProductPaused: isPaused,
              effectiveExpiresAt,
              remainingLabel: isPaused
                ? `${formatRemaining(effectiveExpiresAt, nowMs)} (PAUSED)`
                : formatRemaining(effectiveExpiresAt, nowMs),
            };
          });

          return jsonResponse(enriched);
        } catch (err) {
          console.error("[admin keys error]", err);
          return jsonResponse([]);
        }
      }

      if (url.pathname === "/api/admin/keys" && request.method === "POST") {
        try {
          const body = (await request.json()) as {
            key?: string;
            productId: string;
            keyType?: 'Lifetime' | '30Days' | '7Days' | '1Day' | 'Custom';
            expiresAt?: string;
            maxDevices?: number;
            notes?: string;
            tier?: 'Normal' | 'VIP';
            isVip?: boolean;
            customDays?: number;
            customHours?: number;
            customAmount?: number;
            customUnit?: 'hours' | 'days';
          };
          if (!body.productId) return jsonResponse({ error: "productId is required" }, 400);

          let resellerQuota: Awaited<ReturnType<typeof assertResellerKeyQuota>> | null = null;
          if (authCtx.role === "Reseller") {
            resellerQuota = await assertResellerKeyQuota(env, authCtx.username, body.productId, 1);
            if (!resellerQuota.ok) return jsonResponse({ error: resellerQuota.error }, resellerQuota.status);
          } else if (authCtx.ownerId) {
            const myProds = await getProducts(env, authCtx.ownerId);
            const ok = myProds.some(p => p.id === body.productId || p.slug === body.productId);
            if (!ok) return jsonResponse({ error: "Access denied. Product belongs to another account." }, 403);
          }

          let keyStr = (body.key || "").trim().toUpperCase();
          const isVip = Boolean(
            body.isVip ||
            body.tier === "VIP" ||
            keyStr.includes("VIP") ||
            (body.notes || "").toUpperCase().includes("VIP")
          );

          if (!keyStr) {
            const rand = Array.from(crypto.getRandomValues(new Uint8Array(8)))
              .map((b) => b.toString(16).toUpperCase().padStart(2, "0"))
              .join("");
            const vipTag = isVip ? "VIP-" : "";
            keyStr = `OPELA-${vipTag}${body.productId.toUpperCase()}-${rand.slice(0, 4)}-${rand.slice(4, 8)}-${rand.slice(8, 12)}`;
          }

          if (!isValidLicenseKey(keyStr)) {
            return jsonResponse({ error: "Key must be 4-128 characters: letters, numbers, underscores, and hyphens." }, 400);
          }
          if (await getLicenseKey(env, keyStr)) return jsonResponse({ error: "Key already exists." }, 409);

          const keyType = body.keyType || "Lifetime";
          const { customDays, customHours } = readCustomDuration(keyType, body);
          const durationHours = durationHoursForKeyType(keyType, customDays, customHours);
          if (keyType === "Custom" && durationHours == null) {
            return jsonResponse({ error: "Custom duration requires a positive amount (hours or days)." }, 400);
          }
          const maxDevices = Math.max(1, Number((body as any).maxDevices) || 1);
          const record: LicenseKeyRecord = {
            key: keyStr,
            keyId: crypto.randomUUID(),
            productId: body.productId,
            keyType,
            status: "unused",
            maxDevices,
            usedCount: 0,
            usedBy: null,
            createdAt: new Date().toISOString(),
            // Timed keys get a real expiresAt only when activated.
            expiresAt: durationHours == null ? "Lifetime" : null,
            durationHours,
            durationDays: durationHours == null ? null : durationHours / 24,
            customDays,
            customHours,
            activatedAt: null,
            notes: body.notes || "",
            isVip,
            tier: isVip ? "VIP" : "Normal",
          };

          const paid = resellerQuota?.ok ? resellerQuota.reseller : null;
          if (paid && !(await reserveResellerCredits(env, paid.id, 1))) {
            return jsonResponse({ error: "Insufficient credits." }, 402);
          }
          try {
            await saveLicenseKey(env, record);
          } catch (err) {
            if (paid) await refundResellerCredits(env, paid.id, 1);
            throw err;
          }

          void logActivity(env, {
            type: "key_created",
            username: authCtx.username,
            productId: body.productId,
            status: "success",
            details: `Generated ${isVip ? "VIP " : ""}key ${keyStr.slice(0, 10)}... for ${body.productId}`,
          }, request);

          const keyOwnerId = authCtx.ownerId || (await resolveProductOwnerId(env, body.productId));
          voidWebhook(env, "key.created", {
            title: "🔑 New License Key Created",
            description: `New ${isVip ? "VIP " : ""}license key created for product \`${body.productId}\`.`,
            color: 0x30d158,
            fields: [
              { name: "Key", value: `\`${keyStr}\``, inline: true },
              { name: "Product", value: body.productId, inline: true },
              { name: "Duration", value: keyType, inline: true },
              { name: "Max Devices", value: String(maxDevices), inline: true },
            ],
            ownerId: keyOwnerId,
          });

          return jsonResponse(record);
        } catch (createErr) {
          console.error("[create key error]", createErr);
          return jsonResponse({
            error: "Failed to create key",
            details: createErr instanceof Error ? createErr.message : String(createErr),
          }, 400);
        }
      }

      if (url.pathname === "/api/admin/keys/generate" && request.method === "POST") {
        try {
          const body = (await request.json()) as {
            count: number;
            prefix?: string;
            productId: string;
            keyType?: 'Lifetime' | '30Days' | '7Days' | '1Day' | 'Custom';
            customDays?: number;
            customHours?: number;
            customAmount?: number;
            customUnit?: 'hours' | 'days';
            maxDevices?: number;
            notes?: string;
            tier?: 'Normal' | 'VIP';
            isVip?: boolean;
          };

          let resellerQuota: Awaited<ReturnType<typeof assertResellerKeyQuota>> | null = null;
          const requestedCount = Math.min(Math.max(1, Math.floor(Number(body.count) || 1)), 500);
          if (authCtx.role === "Reseller") {
            if (!body.productId) return jsonResponse({ error: "productId is required" }, 400);
            resellerQuota = await assertResellerKeyQuota(env, authCtx.username, body.productId, requestedCount);
            if (!resellerQuota.ok) return jsonResponse({ error: resellerQuota.error }, resellerQuota.status);
          } else if (authCtx.ownerId) {
            const myProds = await getProducts(env, authCtx.ownerId);
            const ok = myProds.some(p => p.id === body.productId || p.slug === body.productId);
            if (!ok) return jsonResponse({ error: "Access denied. Product belongs to another account." }, 403);
          }

          const count = requestedCount;
          const prefix = (body.prefix || "OPELA-").toUpperCase();
          const batchId = crypto.randomUUID().slice(0, 8);
          const keyType = body.keyType || "Lifetime";
          const isVip = Boolean(
            body.isVip ||
            body.tier === "VIP" ||
            prefix.includes("VIP") ||
            (body.notes || "").toUpperCase().includes("VIP")
          );

          if (!/^[A-Z0-9_-]{0,48}$/.test(prefix)) {
            return jsonResponse({ error: "Prefix can only contain letters, numbers, underscores, and hyphens." }, 400);
          }
          const { customDays, customHours } = readCustomDuration(keyType, body);

          const durationHours = durationHoursForKeyType(keyType, customDays, customHours);
          if (keyType === "Custom" && durationHours == null) {
            return jsonResponse({ error: "Custom duration requires a positive amount (hours or days)." }, 400);
          }

          const paid = resellerQuota?.ok ? resellerQuota.reseller : null;
          if (paid && !(await reserveResellerCredits(env, paid.id, count))) {
            return jsonResponse({ error: "Insufficient credits." }, 402);
          }

          const generated: LicenseKeyRecord[] = [];
          const now = new Date().toISOString();

          const batchMaxDevices = Math.max(1, Number(body.maxDevices) || 1);
          for (let i = 0; i < count; i++) {
            const rand = Array.from(crypto.getRandomValues(new Uint8Array(6)))
              .map((b) => b.toString(16).toUpperCase().padStart(2, "0"))
              .join("");
            const vipTag = isVip && !prefix.includes("VIP") ? "VIP-" : "";
            const key = `${prefix}${vipTag}${body.productId ? body.productId.toUpperCase() + "-" : ""}${rand.slice(0, 4)}-${rand.slice(4, 8)}-${rand.slice(8, 12)}`;

            const rec: LicenseKeyRecord = {
              key,
              keyId: crypto.randomUUID(),
              productId: body.productId,
              keyType,
              status: "unused",
              maxDevices: batchMaxDevices,
              usedCount: 0,
              usedBy: null,
              createdAt: now,
              expiresAt: durationHours == null ? "Lifetime" : null,
              durationHours,
              durationDays: durationHours == null ? null : durationHours / 24,
              customDays,
              customHours,
              activatedAt: null,
              notes: body.notes || "",
              batchId,
              isVip,
              tier: isVip ? "VIP" : "Normal",
            };

            try {
              await saveLicenseKey(env, rec);
            } catch (err) {
              if (paid) await refundResellerCredits(env, paid.id, count - generated.length);
              throw err;
            }
            generated.push(rec);
          }

          void logActivity(env, {
            type: "keys_batch_generated",
            username: authCtx.username,
            productId: body.productId,
            status: "success",
            details: `Generated batch of ${count} keys for ${body.productId || "Universal"} (Batch #${batchId})`,
          }, request);

          const batchOwnerId = authCtx.ownerId || (await resolveProductOwnerId(env, body.productId));
          voidWebhook(env, "key.created", {
            title: "📦 Batch Keys Generated",
            description: `Generated batch of ${count} keys for \`${body.productId || "Universal"}\` (Batch #${batchId}).`,
            color: 0x30d158,
            fields: [
              { name: "Batch ID", value: `#${batchId}`, inline: true },
              { name: "Count", value: String(count), inline: true },
              { name: "Product", value: body.productId || "Universal", inline: true },
              { name: "Duration", value: keyType, inline: true },
              { name: "Max Devices", value: String(batchMaxDevices), inline: true },
            ],
            ownerId: batchOwnerId,
          });

          return jsonResponse({
            batchId,
            count: generated.length,
            keys: generated,
          });
        } catch (genErr) {
          console.error("[generate keys error]", genErr);
          return jsonResponse({
            error: "Failed to generate keys batch",
            details: genErr instanceof Error ? genErr.message : String(genErr),
          }, 400);
        }
      }

      const keyExtendMatch = url.pathname.match(/^\/api\/admin\/keys\/([^/]+)\/extend$/);
      if (keyExtendMatch && request.method === "POST") {
        try {
          const key = decodeURIComponent(keyExtendMatch[1]).trim().toUpperCase();
          const record = await getLicenseKey(env, key);
          if (!record) return jsonResponse({ error: "Key not found" }, 404);

          const body = (await request.json()) as {
            hours?: number;
            days?: number;
            amount?: number;
            unit?: "hours" | "days";
          };

          let addHours = 0;
          if (typeof body.hours === "number" && body.hours > 0) addHours += body.hours;
          if (typeof body.days === "number" && body.days > 0) addHours += body.days * 24;
          if (typeof body.amount === "number" && body.amount > 0) {
            addHours += body.unit === "days" ? body.amount * 24 : body.amount;
          }
          if (!(addHours > 0)) {
            return jsonResponse({ error: "Provide a positive amount of hours or days to add." }, 400);
          }

          if (record.status === "revoked") {
            return jsonResponse({ error: "Cannot extend a revoked key." }, 400);
          }

          const currentHours = resolveKeyDurationHours(record);
          if (currentHours == null || (record.activatedAt && isLifetimeExpiry(record.expiresAt))) {
            return jsonResponse({ error: "Lifetime keys cannot be extended." }, 400);
          }
          const nextHours = currentHours + addHours;
          record.durationHours = nextHours;
          record.durationDays = nextHours / 24;
          record.keyType = "Custom";
          record.customHours = nextHours;
          record.customDays = null;

          if (record.activatedAt && record.expiresAt && !isLifetimeExpiry(record.expiresAt)) {
            const baseMs = Math.max(Date.now(), Date.parse(String(record.expiresAt)) || Date.now());
            record.expiresAt = new Date(baseMs + addHours * 3600 * 1000).toISOString();
            if (record.status === "expired") record.status = "active";

            if (record.usedBy && record.productId) {
              const user = await loadUserByKey(env, `user:${record.usedBy.toLowerCase()}`);
              if (user) {
                const ents = normalizeEntitlements(user.entitlements);
                const idx = ents.findIndex((e) => e.productId === record.productId);
                if (idx >= 0) {
                  ents[idx] = {
                    ...ents[idx],
                    expiresAt: record.expiresAt,
                    licenseKey: record.key,
                  };
                  user.entitlements = ents;
                  await saveUserRecord(env, user);
                }
              }
            }
          } else if (!record.activatedAt) {
            // Unused timed key — bank the extra duration until activation.
            record.expiresAt = null;
          }

          await saveLicenseKey(env, record);

          void logActivity(env, {
            type: "key_extended",
            username: authCtx.username,
            productId: record.productId,
            status: "success",
            details: `Added ${formatDurationHours(addHours)} to key ${key.slice(0, 10)}... (now ${formatDurationHours(nextHours)})`,
          }, request);

          return jsonResponse({
            ...record,
            addedHours: addHours,
            durationLabel: formatDurationHours(nextHours),
          });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to extend key" }, 400);
        }
      }

      const keyRevokeMatch = url.pathname.match(/^\/api\/admin\/keys\/([^/]+)\/(revoke|unrevoke)$/);
      if (keyRevokeMatch && request.method === "POST") {
        try {
          const key = decodeURIComponent(keyRevokeMatch[1]).trim().toUpperCase();
          const action = keyRevokeMatch[2];
          let record: LicenseKeyRecord | null = null;
          if (action === "unrevoke") {
            record = await unrevokeLicenseKey(env, key, authCtx.username);
          } else {
            const existing = await getLicenseKey(env, key);
            if (existing && existing.status === "revoked") {
              record = await unrevokeLicenseKey(env, key, authCtx.username);
            } else {
              record = await revokeLicenseKey(env, key, authCtx.username);
            }
          }
          if (!record) return jsonResponse({ error: "Key not found" }, 404);
          return jsonResponse(record);
        } catch (err) {
          console.error("[keyRevokeMatch unhandled]", err);
          return jsonResponse({
            error: err instanceof Error ? err.message : "Failed to update key revoke status",
            details: String(err)
          }, 500);
        }
      }

      const keyResetMatch = url.pathname.match(/^\/api\/admin\/keys\/([^/]+)\/reset$/);
      if (keyResetMatch && request.method === "POST") {
        try {
          const key = decodeURIComponent(keyResetMatch[1]).trim().toUpperCase();
          const record = await resetLicenseKeyRecord(env, key);
          if (!record) return jsonResponse({ error: "Key not found" }, 404);

          void logActivity(env, {
            type: "key_reset",
            username: authCtx.username,
            productId: record.productId,
            status: "warning",
            details: `Reset key ${key.slice(0, 10)}... back to unused`,
          }, request);

          return jsonResponse(record);
        } catch (err) {
          console.error("[keyResetMatch error]", err);
          return jsonResponse({
            error: err instanceof Error ? err.message : "Failed to reset key",
            details: String(err)
          }, 500);
        }
      }

      if (url.pathname === "/api/admin/keys/reset-all" && request.method === "POST") {
        try {
          if (!isSuperAdmin(authCtx)) {
            return jsonResponse({ error: "Super Admin required for platform-wide key reset." }, 403);
          }
          const list = await listAllLicenseKeys(env);
          let resetCount = 0;
          for (const key of list) {
            const rec = await resetLicenseKeyRecord(env, key.key);
            if (rec) resetCount += 1;
          }

          void logActivity(env, {
            type: "keys_reset_all",
            username: authCtx.username,
            status: "warning",
            details: `Reset ${resetCount} keys to unused`,
          }, request);

          return jsonResponse({ ok: true, resetCount });
        } catch (err) {
          console.error("[keys reset all error]", err);
          return jsonResponse({ ok: false, error: "Failed to reset all keys" }, 500);
        }
      }

      const userResetBindMatch = url.pathname.match(/^\/api\/admin\/users\/([^/]+)\/(?:reset-bind|reset-hwid)$/);
      if (userResetBindMatch && request.method === "POST") {
        const target = decodeURIComponent(userResetBindMatch[1]).trim();
        const keyRecord = await getLicenseKey(env, target);
        if (keyRecord) {
          keyRecord.deviceHwid = null;
          keyRecord.boundIp = null;
          keyRecord.lastIp = null;
          await saveLicenseKey(env, keyRecord);

          if (env.DB) {
            try {
              await env.DB.prepare("DELETE FROM sessions WHERE userRef = ? OR username = ? OR key = ?")
                .bind(`key:${keyRecord.key}`, keyRecord.key, keyRecord.key)
                .run();
            } catch {}
          }

          void logActivity(env, {
            type: "user_hwid_reset",
            username: authCtx.username,
            productId: keyRecord.productId,
            status: "warning",
            details: `Reset HWID & IP binding for key user: ${keyRecord.key}`,
          }, request);

          return jsonResponse({ ok: true, message: `HWID reset for ${keyRecord.key}`, key: keyRecord.key });
        }

        const user = await loadUserByKey(env, `user:${target.toLowerCase()}`);
        if (!user) return jsonResponse({ error: "User or key not found" }, 404);

        if (user.activeSessionToken) {
          await deleteSessionRecord(env, user.activeSessionToken);
        }
        user.boundHwid = null;
        user.boundDeviceId = null;
        user.boundIp = null;
        user.activeSessionToken = null;
        await saveUserRecord(env, user);

        void logActivity(env, {
          type: "user_bind_reset",
          username: authCtx.username,
          status: "warning",
          details: `Reset device/IP bind for ${target}`,
        }, request);

        return jsonResponse(publicUser(user));
      }

      const keyToggleMatch = url.pathname.match(/^\/api\/admin\/keys\/([^/]+)\/toggle$/);
      if (keyToggleMatch && request.method === "POST") {
        try {
          const key = decodeURIComponent(keyToggleMatch[1]).trim().toUpperCase();
          const record = await getLicenseKey(env, key);
          if (!record) return jsonResponse({ error: "Key not found" }, 404);

          record.status = record.status === "active" ? "suspended" : "active";
          await saveLicenseKey(env, record);
          if (record.status === "suspended") {
            await killLicenseSessions(env, record.key);
          }

          void logActivity(env, {
            type: "key_status_toggled",
            username: authCtx.username,
            productId: record.productId,
            status: "warning",
            details: `Toggled key ${key.slice(0, 10)}... status to ${record.status}`,
          }, request);

          return jsonResponse(record);
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to toggle key" }, 500);
        }
      }

      const keyDeleteMatch = url.pathname.match(/^\/api\/admin\/keys\/([^/]+)$/);
      if (keyDeleteMatch && request.method === "DELETE") {
        const key = decodeURIComponent(keyDeleteMatch[1]).trim().toUpperCase();
        await deleteLicenseKey(env, key);

        void logActivity(env, {
          type: "key_deleted",
          username: authCtx.username,
          status: "info",
          details: `Deleted key ${key.slice(0, 10)}...`,
        }, request);

        return jsonResponse({ ok: true });
      }

      if (url.pathname === "/api/admin/keys/bulk" && request.method === "POST") {
        try {
          const body = (await request.json()) as { action: 'revoke' | 'delete' | 'suspend' | 'activate'; keys: string[] };
          const keys = body.keys || [];
          const myProducts = isSuperAdmin(authCtx) ? null : await getProducts(env, authCtx.ownerId);
          const allowedProductIds = myProducts
            ? new Set(myProducts.map((p) => p.id).concat(myProducts.map((p) => p.slug)))
            : null;
          let processed = 0;

          for (const rawKey of keys) {
            const k = rawKey.trim().toUpperCase();
            const rec = await getLicenseKey(env, k);
            if (!rec) continue;
            if (allowedProductIds && !allowedProductIds.has(rec.productId)) continue;

            if (body.action === "delete") {
              await deleteLicenseKey(env, k);
            } else if (body.action === "revoke") {
              await revokeLicenseKey(env, k, authCtx.username);
            } else if (body.action === "suspend") {
              rec.status = "suspended";
              await saveLicenseKey(env, rec);
              await killLicenseSessions(env, k);
            } else if (body.action === "activate") {
              if (rec.status === "revoked") {
                await unrevokeLicenseKey(env, k, authCtx.username);
              } else {
                rec.status = "active";
                await saveLicenseKey(env, rec);
              }
            }
            processed += 1;
          }

          void logActivity(env, {
            type: `bulk_keys_${body.action}`,
            username: authCtx.username,
            status: "warning",
            details: `Performed ${body.action} on ${processed} keys`,
          }, request);

          return jsonResponse({ ok: true, processed });
        } catch {
          return jsonResponse({ error: "Failed to perform bulk action on keys" }, 400);
        }
      }

      // --- 7. User Management ---
      if (url.pathname === "/api/admin/users" && request.method === "GET") {
        try {
          const [keys, products, dbUsers] = await Promise.all([
            listAllLicenseKeys(env, authCtx.ownerId),
            getProducts(env, authCtx.ownerId),
            listAllUsers(env, authCtx.ownerId),
          ]);
          const prodMap = new Map(products.map((p) => [p.id, p]));
          const nowMs = Date.now();

          // Include any actual staff admin accounts
          const staffUsers = dbUsers
            .filter((u) => Boolean(u.role && ["Super Admin", "Admin", "Product Manager", "Support"].includes(u.role)))
            .map((u) => ({
              key: u.username,
              username: u.username,
              userRef: u.userRef,
              role: u.role,
              status: u.status,
              productId: "*",
              productName: "Staff Account",
              isVip: false,
              tier: "Staff",
              boundHwid: u.boundHwid || null,
              boundIp: u.boundIp || null,
              lastLoginAt: u.lastLoginAt || null,
              createdAt: u.createdAt || null,
              expiresAt: "Lifetime",
              remainingLabel: "Permanent",
              isStaff: true,
            }));

          // KeyAuth model: Users directory ONLY contains keys that have been redeemed / activated / used
          const usedKeys = keys.filter((k) => {
            if (k.status === "unused" && !k.deviceHwid && !k.activatedAt && !k.lastUsedAt && !k.usedBy && (!k.usedCount || k.usedCount === 0)) {
              return false;
            }
            return true;
          });

          const keyUsers = usedKeys.map((k) => {
            const prod = prodMap.get(k.productId) || products.find((p) => p.slug === k.productId);
            const isVip = isKeyVip(k);
            const durHours = resolveKeyDurationHours(k);
            const isPaused = Boolean(prod && prod.isPaused);
            let effectiveExpiresAt = k.expiresAt;
            if (isPaused && prod?.pausedAt && !isLifetimeExpiry(effectiveExpiresAt) && effectiveExpiresAt) {
              const pausedAtMs = Date.parse(prod.pausedAt);
              if (!Number.isNaN(pausedAtMs)) {
                const pauseElapsed = Math.max(0, nowMs - pausedAtMs);
                const origMs = Date.parse(effectiveExpiresAt);
                if (!Number.isNaN(origMs)) {
                  effectiveExpiresAt = new Date(origMs + pauseElapsed).toISOString();
                }
              }
            }
            return {
              key: k.key,
              username: k.key,
              userRef: `key:${k.key}`,
              role: isVip ? "VIP User" : "User",
              status: isPaused ? "paused" : k.status,
              isProductPaused: isPaused,
              productId: k.productId,
              productName: prod ? prod.name : (k.productId === "*" ? "All Products" : k.productId),
              isVip,
              tier: (isVip ? "VIP" : "Normal") as "VIP" | "Normal",
              boundHwid: k.deviceHwid || null,
              boundIp: k.boundIp || k.lastIp || null,
              lastIp: k.lastIp || k.boundIp || null,
              createdAt: k.createdAt,
              activatedAt: k.activatedAt || null,
              lastLoginAt: k.lastUsedAt || k.activatedAt || null,
              expiresAt: effectiveExpiresAt,
              remainingLabel: isPaused
                ? `${formatRemaining(effectiveExpiresAt, nowMs)} (PAUSED)`
                : formatRemaining(effectiveExpiresAt, nowMs),
              durationLabel: formatDurationHours(durHours),
              keyType: k.keyType,
              isStaff: false,
            };
          });

          return jsonResponse([...staffUsers, ...keyUsers]);
        } catch (err) {
          console.error("[admin users error]", err);
          return jsonResponse([]);
        }
      }

      const userDetailMatch = url.pathname.match(/^\/api\/admin\/users\/([^/]+)\/detail$/);
      if (userDetailMatch && request.method === "GET") {
        const target = decodeURIComponent(userDetailMatch[1]).trim();
        const keyRecord = await getLicenseKey(env, target);
        if (keyRecord) {
          const nowMs = Date.now();
          const durHours = resolveKeyDurationHours(keyRecord);
          const isVip = isKeyVip(keyRecord);
          const products = await getProducts(env);
          const prod = products.find((p) => p.id === keyRecord.productId || p.slug === keyRecord.productId);

          return jsonResponse({
            user: {
              key: keyRecord.key,
              username: keyRecord.key,
              role: isVip ? "VIP User" : "User",
              status: keyRecord.status,
              productId: keyRecord.productId,
              productName: prod ? prod.name : keyRecord.productId,
              isVip,
              tier: isVip ? "VIP" : "Normal",
              boundHwid: keyRecord.deviceHwid || null,
              boundIp: keyRecord.boundIp || keyRecord.lastIp || null,
              lastLoginAt: keyRecord.lastUsedAt || null,
              createdAt: keyRecord.createdAt,
              expiresAt: keyRecord.expiresAt,
            },
            licenses: [
              (() => {
                const isPaused = Boolean(prod && prod.isPaused);
                let effectiveExpiresAt = keyRecord.expiresAt;
                if (isPaused && prod?.pausedAt && !isLifetimeExpiry(effectiveExpiresAt) && effectiveExpiresAt) {
                  const pausedAtMs = Date.parse(prod.pausedAt);
                  if (!Number.isNaN(pausedAtMs)) {
                    const pauseElapsed = Math.max(0, nowMs - pausedAtMs);
                    const origMs = Date.parse(effectiveExpiresAt);
                    if (!Number.isNaN(origMs)) {
                      effectiveExpiresAt = new Date(origMs + pauseElapsed).toISOString();
                    }
                  }
                }
                return {
                  productId: keyRecord.productId,
                  productName: prod ? prod.name : keyRecord.productId,
                  licenseKey: keyRecord.key,
                  keyType: keyRecord.keyType,
                  activatedAt: keyRecord.activatedAt || null,
                  expiresAt: effectiveExpiresAt,
                  remainingMs: remainingMs(effectiveExpiresAt, nowMs),
                  remainingLabel: isPaused
                    ? `${formatRemaining(effectiveExpiresAt, nowMs)} (PAUSED)`
                    : formatRemaining(effectiveExpiresAt, nowMs),
                  durationLabel: formatDurationHours(durHours),
                  keyStatus: isPaused ? "paused" : keyRecord.status,
                  isVip,
                };
              })(),
            ],
            playtime: {
              totalSeconds: 0,
              totalLabel: "—",
              lastLoginAt: keyRecord.lastUsedAt || null,
              lastHeartbeatAt: keyRecord.lastUsedAt || null,
            },
          });
        }

        const user = await loadUserByKey(env, `user:${target.toLowerCase()}`);
        if (!user) return jsonResponse({ error: "User not found" }, 404);

        const nowMs = Date.now();
        const products = await getProducts(env);
        const ents = await syncActiveEntitlements(env, user);
        const licenses = [];
        for (const entry of ents) {
          let keyRec: LicenseKeyRecord | null = null;
          if (entry.licenseKey) {
            keyRec = await getLicenseKey(env, entry.licenseKey);
          }
          let effectiveExpiresAt = entry.expiresAt;
          const prod = products.find((p) => p.id === entry.productId || p.slug === entry.productId);
          const isPaused = prod ? prod.isPaused : false;
          if (prod && prod.isPaused && prod.pausedAt && !isLifetimeExpiry(effectiveExpiresAt) && effectiveExpiresAt) {
            const pausedAtMs = Date.parse(prod.pausedAt);
            if (!Number.isNaN(pausedAtMs)) {
              const pauseElapsed = Math.max(0, nowMs - pausedAtMs);
              const origMs = Date.parse(effectiveExpiresAt);
              if (!Number.isNaN(origMs)) {
                effectiveExpiresAt = new Date(origMs + pauseElapsed).toISOString();
              }
            }
          }
          licenses.push({
            productId: entry.productId,
            licenseKey: entry.licenseKey || keyRec?.key || null,
            keyType: keyRec?.keyType || null,
            activatedAt: entry.activatedAt || keyRec?.activatedAt || null,
            expiresAt: effectiveExpiresAt,
            remainingMs: remainingMs(effectiveExpiresAt, nowMs),
            remainingLabel: isPaused ? `${formatRemaining(effectiveExpiresAt, nowMs)} (PAUSED)` : formatRemaining(effectiveExpiresAt, nowMs),
            durationLabel: formatDurationHours(keyRec ? resolveKeyDurationHours(keyRec) : null),
            keyStatus: isPaused ? "paused" : (keyRec?.status || null),
          });
        }

        return jsonResponse({
          user: publicUser(user),
          playtime: {
            totalSeconds: user.totalPlaySeconds || 0,
            totalLabel: formatPlayDuration(user.totalPlaySeconds || 0),
            lastHeartbeatAt: user.lastHeartbeatAt || null,
            sessionStartedAt: user.playSessionStartedAt || null,
            lastLoginAt: user.lastLoginAt || null,
          },
          licenses,
        });
      }

      if (url.pathname === "/api/admin/users" && request.method === "POST") {
        try {
          const body = (await request.json()) as {
            username: string;
            password?: string;
            role?: string;
            status?: string;
            entitlements?: string[];
            isGuest?: boolean;
          };

          if (!body.username) return jsonResponse({ error: "username is required" }, 400);
          const rawUsername = body.username.trim();
          const canonical = `user:${rawUsername.toLowerCase()}`;

          let existing = await loadUserByKey(env, canonical);
          const isEdit = Boolean(existing);
          const now = new Date().toISOString();

          let hash = existing ? existing.passwordHash : "";
          if (body.password) {
            hash = await hashPassword(body.password);
          } else if (!isEdit) {
            return jsonResponse({ error: "password is required for new users" }, 400);
          }

          const entitlements = body.entitlements
            ? normalizeEntitlements(body.entitlements)
            : normalizeEntitlements(existing?.entitlements);

          const record: UserRecord = {
            username: rawUsername,
            userRef: `user:${rawUsername}`,
            passwordHash: hash,
            role: body.role || existing?.role || "User",
            status: body.status || existing?.status || "active",
            entitlements,
            isGuest: body.isGuest ?? existing?.isGuest ?? false,
            createdAt: existing?.createdAt || now,
            lastLoginAt: existing?.lastLoginAt || null,
            boundHwid: existing?.boundHwid ?? null,
            boundIp: existing?.boundIp ?? null,
            boundDeviceId: existing?.boundDeviceId ?? null,
            activeSessionToken: existing?.activeSessionToken ?? null,
            lastHeartbeatAt: existing?.lastHeartbeatAt ?? null,
            totalPlaySeconds: existing?.totalPlaySeconds ?? 0,
            playSessionStartedAt: existing?.playSessionStartedAt ?? null,
            ownerId: existing?.ownerId ?? null,
          };

          await saveUserRecord(env, record);

          void logActivity(env, {
            type: isEdit ? "user_updated" : "user_created",
            username: authCtx.username,
            status: "success",
            details: `${isEdit ? "Updated" : "Created"} user: ${rawUsername} (${record.role})`,
          }, request);

          const { passwordHash: _omit, ...safe } = record;
          return jsonResponse(safe);
        } catch {
          return jsonResponse({ error: "Failed to save user" }, 400);
        }
      }

      const userSuspendMatch = url.pathname.match(/^\/api\/admin\/users\/([^/]+)\/suspend$/);
      if (userSuspendMatch && request.method === "POST") {
        const target = decodeURIComponent(userSuspendMatch[1]).trim();
        const keyRecord = await getLicenseKey(env, target);
        if (keyRecord) {
          keyRecord.status = keyRecord.status === "suspended" ? "active" : "suspended";
          await saveLicenseKey(env, keyRecord);
          if (keyRecord.status === "suspended") {
            await killLicenseSessions(env, keyRecord.key);
          }
          void logActivity(env, {
            type: "user_status_changed",
            username: authCtx.username,
            productId: keyRecord.productId,
            status: "warning",
            details: `Changed key user ${keyRecord.key} status to ${keyRecord.status}`,
          }, request);
          return jsonResponse({ ok: true, status: keyRecord.status, key: keyRecord.key });
        }

        const user = await loadUserByKey(env, `user:${target.toLowerCase()}`);
        if (!user) return jsonResponse({ error: "User not found" }, 404);

        user.status = user.status === "suspended" ? "active" : "suspended";
        await saveUserRecord(env, user);
        if (user.status === "suspended") {
          await killUserSessions(env, user.username);
        }

        void logActivity(env, {
          type: "user_status_changed",
          username: authCtx.username,
          status: "warning",
          details: `Changed ${target} status to ${user.status}`,
        }, request);

        return jsonResponse(publicUser(user));
      }

      const userRevokeMatch = url.pathname.match(/^\/api\/admin\/users\/([^/]+)\/(revoke|unrevoke)$/);
      if (userRevokeMatch && request.method === "POST") {
        const target = decodeURIComponent(userRevokeMatch[1]).trim();
        const action = userRevokeMatch[2];
        const keyRecord = await getLicenseKey(env, target);
        if (keyRecord) {
          let res: LicenseKeyRecord | null = null;
          if (action === "unrevoke" || keyRecord.status === "revoked") {
            res = await unrevokeLicenseKey(env, keyRecord.key, authCtx.username);
          } else {
            res = await revokeLicenseKey(env, keyRecord.key, authCtx.username);
          }
          const finalStatus = res ? res.status : "active";
          return jsonResponse(res || { ok: true, status: finalStatus });
        }
        return jsonResponse({ error: "User key not found" }, 404);
      }

      const userResetPwMatch = url.pathname.match(/^\/api\/admin\/users\/([^/]+)\/reset-password$/);
      if (userResetPwMatch && request.method === "POST") {
        const username = decodeURIComponent(userResetPwMatch[1]).trim();
        const body = (await request.json()) as { password?: string };
        if (!body.password || body.password.length < 8) {
          return jsonResponse({ error: "Password must be at least 8 characters" }, 400);
        }

        const user = await loadUserByKey(env, `user:${username.toLowerCase()}`);
        if (!user) return jsonResponse({ error: "User not found" }, 404);

        user.passwordHash = await hashPassword(body.password);
        await saveUserRecord(env, user);
        await requireDb(env).prepare("UPDATE sellers SET passwordHash = ? WHERE LOWER(username) = LOWER(?)")
          .bind(user.passwordHash, user.username).run();
        await killUserSessions(env, user.username);

        void logActivity(env, {
          type: "user_password_reset",
          username: authCtx.username,
          status: "warning",
          details: `Admin reset password for ${username}`,
        }, request);

        return jsonResponse({ ok: true, message: "Password reset successfully" });
      }

      const userDelMatch = url.pathname.match(/^\/api\/admin\/users\/([^/]+)$/);
      if (userDelMatch && request.method === "DELETE") {
        const target = decodeURIComponent(userDelMatch[1]).trim();
        const keyRecord = await getLicenseKey(env, target);
        if (keyRecord) {
          await deleteLicenseKey(env, keyRecord.key);
          void logActivity(env, {
            type: "user_deleted",
            username: authCtx.username,
            productId: keyRecord.productId,
            status: "warning",
            details: `Deleted user key: ${keyRecord.key}`,
          }, request);
          return jsonResponse({ ok: true });
        }

        await deleteUserRecord(env, target);

        void logActivity(env, {
          type: "user_deleted",
          username: authCtx.username,
          status: "warning",
          details: `Deleted user: ${target}`,
        }, request);

        return jsonResponse({ ok: true });
      }

      // --- 8. Monitoring & Activity Logs ---
      if (url.pathname === "/api/admin/activity" && request.method === "GET") {
        const typeFilter = url.searchParams.get("type");
        const pIdFilter = url.searchParams.get("productId");
        const userFilter = (url.searchParams.get("user") || "").toLowerCase();
        const tenantProductIds = await getTenantProductIds(env, authCtx);

        let logs: ActivityLog[] = [];
        if (env.DB) {
          try {
            let query = "SELECT * FROM activity_logs WHERE 1=1";
            const params: unknown[] = [];
            if (tenantProductIds !== null) {
              if (tenantProductIds.length === 0) {
                query += " AND 0=1";
              } else {
                const ph = tenantProductIds.map(() => "?").join(",");
                query += ` AND productId IN (${ph})`;
                params.push(...tenantProductIds);
              }
            }
            if (typeFilter && typeFilter !== "all") {
              query += " AND type = ?";
              params.push(typeFilter);
            }
            if (pIdFilter && pIdFilter !== "all") {
              if (tenantProductIds !== null && !tenantProductIds.includes(pIdFilter)) {
                return jsonResponse([]);
              }
              query += " AND productId = ?";
              params.push(pIdFilter);
            }
            if (userFilter) {
              query += " AND LOWER(username) LIKE ?";
              params.push(`%${userFilter}%`);
            }
            query += " ORDER BY timestamp DESC LIMIT 100";
            const { results } = await env.DB.prepare(query).bind(...params).all<Record<string, unknown>>();
            if (results && results.length > 0) {
              logs = results.map((r) => ({
                id: String(r.id),
                type: String(r.type),
                username: r.username ? String(r.username) : null,
                productId: r.productId ? String(r.productId) : null,
                status: (r.status as ActivityLog["status"]) || "info",
                details: String(r.details || ""),
                ip: r.ip ? String(r.ip) : null,
                userAgent: r.userAgent ? String(r.userAgent) : null,
                timestamp: String(r.timestamp),
              }));
            }
          } catch (err) {
            console.warn("[admin activity D1 error]", err);
          }
        }

        return jsonResponse(logs);
      }

      if (url.pathname === "/api/admin/activity" && request.method === "DELETE") {
        if (!isSuperAdmin(authCtx)) {
          const tenantProductIds = await getTenantProductIds(env, authCtx);
          if (!tenantProductIds || tenantProductIds.length === 0) {
            return jsonResponse({ ok: true, message: "Nothing to clear" });
          }
          if (env.DB) {
            const ph = tenantProductIds.map(() => "?").join(",");
            await env.DB.prepare(`DELETE FROM activity_logs WHERE productId IN (${ph})`).bind(...tenantProductIds).run();
          }
          return jsonResponse({ ok: true, message: "Your activity logs cleared" });
        }
        if (env.DB) {
          try {
            await env.DB.prepare("DELETE FROM activity_logs").run();
          } catch {}
        }
        try {
          await env.CATALOG_KV.put("activity_recent", JSON.stringify([]));
        } catch {}
        return jsonResponse({ ok: true, message: "Activity logs cleared" });
      }

      // --- 9. System Settings ---
      if (url.pathname === "/api/admin/settings" && request.method === "GET") {
        const settings = await getSystemSettings(env);
        return jsonResponse(isSuperAdmin(authCtx) ? settings : { ...settings, webhookUrl: null });
      }

      if (url.pathname === "/api/admin/settings" && request.method === "POST") {
        try {
          if (!isSuperAdmin(authCtx)) {
            return jsonResponse({ error: "Super Admin required to change platform settings." }, 403);
          }
          const body = (await request.json()) as Partial<SystemSettings>;
          const current = await getSystemSettings(env);
          const merged = { ...current, ...body };
          await saveSystemSettings(env, merged);

          void logActivity(env, {
            type: "settings_updated",
            username: authCtx.username,
            status: "info",
            details: "Updated platform system settings",
          }, request);

          return jsonResponse(merged);
        } catch {
          return jsonResponse({ error: "Failed to save settings" }, 400);
        }
      }

      // --- Loader Update (portable ZIP metadata; file hosted on GitHub/etc.) ---
      if (url.pathname === "/api/admin/loader/update" && request.method === "GET") {
        const record = await getAppSetting<LoaderUpdateRecord>(env, "loader:update:current", env.CATALOG_KV);
        return jsonResponse(record ?? {
          version: "",
          downloadUrl: "",
          sha256: "",
          sizeBytes: 0,
          mandatory: true,
          enabled: false,
          releaseNotes: "",
          publishedAt: null,
        });
      }

      if (url.pathname === "/api/admin/loader/update" && request.method === "PUT") {
        try {
          const body = (await request.json()) as Partial<LoaderUpdateRecord>;
          const version = String(body.version ?? "").trim();
          const downloadUrl = String(body.downloadUrl ?? "").trim();
          const sha256 = String(body.sha256 ?? "").trim().toLowerCase();

          if (!version) return jsonResponse({ error: "version is required" }, 400);
          if (!downloadUrl.startsWith("https://")) {
            return jsonResponse({ error: "downloadUrl must be an https:// URL" }, 400);
          }
          if (!/^[a-f0-9]{64}$/.test(sha256)) {
            return jsonResponse({ error: "sha256 must be a 64-character hex digest" }, 400);
          }

          const record: LoaderUpdateRecord = {
            version,
            downloadUrl,
            sha256,
            sizeBytes: typeof body.sizeBytes === "number" ? body.sizeBytes : Number(body.sizeBytes) || 0,
            mandatory: body.mandatory !== false,
            enabled: body.enabled !== false,
            releaseNotes: String(body.releaseNotes ?? "").trim() || undefined,
            publishedAt: new Date().toISOString(),
            updatedBy: authCtx.username,
          };

          await saveAppSetting(env, "loader:update:current", record, env.CATALOG_KV);

          void logActivity(env, {
            type: "loader_update_published",
            username: authCtx.username,
            status: "success",
            details: `Published loader update v${record.version} (enabled=${record.enabled})`,
          }, request);

          return jsonResponse(record);
        } catch {
          return jsonResponse({ error: "Failed to save loader update" }, 400);
        }
      }

      // --- Active Online Sessions (tenant-scoped) ---
      if (url.pathname === "/api/admin/sessions" && request.method === "GET") {
        let sessions: Array<Record<string, unknown>> = [];
        if (env.DB) {
          try {
            const tenantProductIds = await getTenantProductIds(env, authCtx);
            const scope = buildTenantSessionWhere(tenantProductIds);
            const query = `SELECT * FROM sessions WHERE (${scope.sql}) ORDER BY lastHeartbeatAt DESC LIMIT 150`;
            const { results } = await env.DB.prepare(query).bind(...scope.params).all<Record<string, unknown>>();
            if (results && results.length > 0) {
              const nowMs = Date.now();
              sessions = results.map((r) => {
                const lastHbMs = Date.parse(String(r.lastHeartbeatAt || r.createdAt || ""));
                const isAlive = !Number.isNaN(lastHbMs) && (nowMs - lastHbMs < 180 * 1000);
                return {
                  token: String(r.token),
                  key: r.key ? String(r.key) : null,
                  username: String(r.username || r.key || "Unknown"),
                  productId: r.productId ? String(r.productId) : null,
                  role: String(r.role || "User"),
                  hwid: r.hwid ? String(r.hwid) : null,
                  deviceId: r.deviceId ? String(r.deviceId) : null,
                  ip: r.ip ? String(r.ip) : null,
                  createdAt: String(r.createdAt),
                  lastHeartbeatAt: String(r.lastHeartbeatAt),
                  isAlive,
                };
              });
            }
          } catch (err) {
            console.warn("[admin sessions D1 error]", err);
          }
        }
        return jsonResponse(sessions);
      }

      const sessionKillMatch = url.pathname.match(/^\/api\/admin\/sessions\/([^/]+)$/);
      if (sessionKillMatch && request.method === "DELETE") {
        const token = decodeURIComponent(sessionKillMatch[1]).trim();
        const existing = await getSessionRecord(env, token);
        if (!existing) return jsonResponse({ error: "Session not found" }, 404);

        if (!isSuperAdmin(authCtx)) {
          const tenantProductIds = await getTenantProductIds(env, authCtx);
          const allowed = new Set(tenantProductIds || []);
          const productId = existing.productId ? String(existing.productId) : "";
          const keyStr = existing.key ? String(existing.key) : "";
          let allowedByKey = false;
          if (keyStr && allowed.size > 0) {
            const keyRec = await getLicenseKey(env, keyStr);
            if (keyRec && allowed.has(keyRec.productId)) allowedByKey = true;
          }
          if (!(productId && allowed.has(productId)) && !allowedByKey) {
            return jsonResponse({ error: "Session access denied" }, 403);
          }
        }

        await deleteSessionRecord(env, token);

        void logActivity(env, {
          type: "session_killed",
          username: authCtx.username,
          productId: existing.productId ? String(existing.productId) : null,
          status: "warning",
          details: `Terminated active session: ${token.slice(0, 8)}...`,
        }, request);

        return jsonResponse({ ok: true, message: "Session terminated successfully." });
      }

      // --- Diagnostics & Health Endpoint ---
      if (url.pathname === "/api/admin/health" && request.method === "GET") {
        const healthResults: Record<string, unknown> = {
          service: "OpelaAuth Gateway",
          timestamp: new Date().toISOString(),
          edgeColo: (request as any).cf?.colo || "EDGE",
          status: "healthy",
          checks: {},
        };

        const checks: Record<string, { status: "ok" | "degraded" | "down"; latencyMs: number; details?: string }> = {};

        // 1. D1 Database Check
        if (env.DB) {
          const d1Start = Date.now();
          try {
            await env.DB.prepare("SELECT 1").first();
            const d1Latency = Date.now() - d1Start;
            checks.database = {
              status: d1Latency > 300 ? "degraded" : "ok",
              latencyMs: d1Latency,
              details: "Cloudflare D1 SQL Online",
            };
          } catch (d1Err) {
            checks.database = {
              status: "down",
              latencyMs: Date.now() - d1Start,
              details: d1Err instanceof Error ? d1Err.message : String(d1Err),
            };
            healthResults.status = "degraded";
          }
        } else {
          checks.database = { status: "degraded", latencyMs: 0, details: "D1 binding missing, KV fallback active" };
        }

        // 2. KV Cache Check
        const kvStart = Date.now();
        try {
          await env.CATALOG_KV.get("system_settings");
          const kvLatency = Date.now() - kvStart;
          checks.kvCache = {
            status: kvLatency > 200 ? "degraded" : "ok",
            latencyMs: kvLatency,
            details: "Global KV Cache Operational",
          };
        } catch (kvErr) {
          checks.kvCache = {
            status: "down",
            latencyMs: Date.now() - kvStart,
            details: kvErr instanceof Error ? kvErr.message : String(kvErr),
          };
          healthResults.status = "degraded";
        }

        // 3. ONP Gateway Host Key
        const hasHostKey = Boolean(env.ONP_HOST_PRIVATE_KEY?.trim());
        checks.onpGateway = {
          status: hasHostKey ? "ok" : "down",
          latencyMs: 0,
          details: hasHostKey ? "Host Private Key Provisioned" : "ONP_HOST_PRIVATE_KEY secret missing",
        };
        if (!hasHostKey) healthResults.status = "degraded";

        healthResults.checks = checks;
        return jsonResponse(healthResults);
      }

      // --- Multi-Webhook Management Endpoints ---
      if (url.pathname === "/api/admin/webhooks" && request.method === "GET") {
        const webhooks = await getWebhooks(env, authCtx.ownerId);
        return jsonResponse(webhooks);
      }

      if (url.pathname === "/api/admin/webhooks" && request.method === "POST") {
        try {
          const body = (await request.json()) as Partial<WebhookEndpointRecord>;
          const name = String(body.name || "").trim();
          const targetUrl = String(body.url || "").trim();
          if (!name) return jsonResponse({ error: "Webhook name is required." }, 400);
          if (!isAllowedWebhookUrl(targetUrl)) {
            return jsonResponse({ error: "Webhook URL must be HTTPS Discord webhook (discord.com / discordapp.com)." }, 400);
          }

          const allWebhooks = await getWebhooks(env);
          const nowIso = new Date().toISOString();
          const existingId = body.id ? String(body.id).trim() : null;
          let record: WebhookEndpointRecord;

          if (existingId) {
            const idx = allWebhooks.findIndex((w) => w.id === existingId);
            if (idx === -1) return jsonResponse({ error: "Webhook not found." }, 404);
            if (!canAccessOwner(authCtx, allWebhooks[idx].ownerId)) {
              return jsonResponse({ error: "Webhook access denied." }, 403);
            }
            record = {
              ...allWebhooks[idx],
              name,
              url: targetUrl,
              events: Array.isArray(body.events) && body.events.length > 0 ? body.events : ["*"],
              isEnabled: body.isEnabled !== false,
              notes: body.notes ? String(body.notes).trim() : undefined,
              updatedAt: nowIso,
            };
            allWebhooks[idx] = record;
          } else {
            record = {
              id: crypto.randomUUID(),
              name,
              url: targetUrl,
              events: Array.isArray(body.events) && body.events.length > 0 ? body.events : ["*"],
              isEnabled: body.isEnabled !== false,
              notes: body.notes ? String(body.notes).trim() : undefined,
              ownerId: authCtx.ownerId || null,
              createdAt: nowIso,
              updatedAt: nowIso,
              lastTriggeredAt: null,
              lastStatus: null,
            };
            allWebhooks.unshift(record);
          }

          await saveWebhooks(env, allWebhooks);

          void logActivity(env, {
            type: existingId ? "webhook_updated" : "webhook_created",
            username: authCtx.username,
            status: "success",
            details: `${existingId ? "Updated" : "Created"} webhook endpoint: ${record.name}`,
          }, request);

          return jsonResponse(record);
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to save webhook." }, 500);
        }
      }

      const webhookToggleMatch = url.pathname.match(/^\/api\/admin\/webhooks\/([^/]+)\/toggle$/);
      if (webhookToggleMatch && request.method === "POST") {
        const id = decodeURIComponent(webhookToggleMatch[1]).trim();
        const webhooks = await getWebhooks(env);
        const record = webhooks.find((w) => w.id === id);
        if (!record) return jsonResponse({ error: "Webhook not found." }, 404);
        if (!canAccessOwner(authCtx, record.ownerId)) {
          return jsonResponse({ error: "Webhook access denied." }, 403);
        }

        record.isEnabled = !record.isEnabled;
        record.updatedAt = new Date().toISOString();
        await saveWebhooks(env, webhooks);

        void logActivity(env, {
          type: "webhook_toggled",
          username: authCtx.username,
          status: "info",
          details: `Toggled webhook "${record.name}" to ${record.isEnabled ? "active" : "inactive"}`,
        }, request);

        return jsonResponse(record);
      }

      const webhookDelMatch = url.pathname.match(/^\/api\/admin\/webhooks\/([^/]+)$/);
      if (webhookDelMatch && request.method === "DELETE") {
        const id = decodeURIComponent(webhookDelMatch[1]).trim();
        const webhooks = await getWebhooks(env);
        const existing = webhooks.find((w) => w.id === id);
        if (!existing) return jsonResponse({ error: "Webhook not found." }, 404);
        if (!canAccessOwner(authCtx, existing.ownerId)) {
          return jsonResponse({ error: "Webhook access denied." }, 403);
        }
        const filtered = webhooks.filter((w) => w.id !== id);
        if (filtered.length === webhooks.length) {
          return jsonResponse({ error: "Webhook not found." }, 404);
        }
        await saveWebhooks(env, filtered);

        void logActivity(env, {
          type: "webhook_deleted",
          username: authCtx.username,
          status: "info",
          details: `Deleted webhook endpoint: ${id}`,
        }, request);

        return jsonResponse({ ok: true });
      }

      // --- Webhook Testing Endpoint ---
      if (url.pathname === "/api/admin/webhooks/test" && request.method === "POST") {
        try {
          const body = (await request.json().catch(() => ({}))) as { id?: string; webhookUrl?: string };
          const webhooks = await getWebhooks(env);
          let targetUrl = "";
          let matchedWh: WebhookEndpointRecord | undefined;

          if (body.id) {
            matchedWh = webhooks.find((w) => w.id === body.id);
            if (!matchedWh) return jsonResponse({ error: "Webhook not found." }, 404);
            if (!canAccessOwner(authCtx, matchedWh.ownerId)) {
              return jsonResponse({ error: "Webhook access denied." }, 403);
            }
            targetUrl = matchedWh.url.trim();
          }

          if (!targetUrl) {
            const settings = await getSystemSettings(env);
            targetUrl = (body.webhookUrl || (isSuperAdmin(authCtx) ? settings.webhookUrl : "") || "").trim();
          }

          if (!targetUrl) {
            return jsonResponse({ error: "No webhook URL provided or configured." }, 400);
          }

          if (!isAllowedWebhookUrl(targetUrl)) {
            return jsonResponse({ error: "Webhook URL must be HTTPS Discord webhook (discord.com / discordapp.com)." }, 400);
          }

          const isDiscord = true;
          let testBody: string;

          if (isDiscord) {
            testBody = JSON.stringify({
              username: "OpelaAuth Gateway",
              avatar_url: "https://auth.example.com/brand-logo.png",
              embeds: [{
                title: "🔔 [OpelaAuth] Verification Ping",
                description: "This is a diagnostic notification confirming that your webhook endpoint is properly configured and receiving events from the OpelaAuth Security Gateway.",
                color: 0x00d26a,
                fields: [
                  { name: "Sender", value: authCtx.username, inline: true },
                  { name: "Endpoint Name", value: matchedWh ? matchedWh.name : "Custom Test Ping", inline: true },
                  { name: "Gateway Host", value: GATEWAY_HOST, inline: true },
                ],
                footer: { text: "OpelaAuth Security Gateway • Integration Test" },
                timestamp: new Date().toISOString(),
              }],
            });
          } else {
            testBody = JSON.stringify({
              event: "webhook.test",
              timestamp: new Date().toISOString(),
              sender: authCtx.username,
              endpoint: matchedWh ? matchedWh.name : undefined,
              message: "OpelaAuth webhook test ping successful.",
            });
          }

          const resp = await fetch(targetUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: testBody,
          });

          const nowIso = new Date().toISOString();
          if (matchedWh) {
            matchedWh.lastTriggeredAt = nowIso;
            matchedWh.lastStatus = resp.ok ? "success" : "failure";
            await saveWebhooks(env, webhooks);
          }

          if (!resp.ok) {
            const errText = await resp.text().catch(() => "");
            return jsonResponse({ error: `Webhook returned HTTP ${resp.status}: ${errText}` }, 400);
          }

          return jsonResponse({ ok: true, message: "Test webhook delivered successfully." });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to dispatch test webhook." }, 500);
        }
      }

      // --- Blacklist Management Endpoints (HWID & IP) ---
      if (url.pathname === "/api/admin/blacklists" && request.method === "GET") {
        const list = await getBlacklists(env, authCtx.ownerId);
        return jsonResponse(list);
      }

      if (url.pathname === "/api/admin/blacklists" && request.method === "POST") {
        try {
          const body = (await request.json()) as {
            type: "hwid" | "ip";
            value: string;
            reason?: string;
          };
          const type = body.type === "ip" ? "ip" : "hwid";
          const value = String(body.value || "").trim().toLowerCase();
          if (!value) return jsonResponse({ error: "Blacklist target value is required." }, 400);

          const record: BlacklistRecord = {
            id: crypto.randomUUID(),
            type,
            value,
            reason: body.reason ? String(body.reason).trim() : "Administrative ban",
            bannedBy: authCtx.username,
            ownerId: authCtx.ownerId || null,
            createdAt: new Date().toISOString(),
          };

          await saveBlacklistRecord(env, record);

          void logActivity(env, {
            type: "blacklist_added",
            username: authCtx.username,
            status: "warning",
            details: `Banned ${type.toUpperCase()}: ${value} (Reason: ${record.reason})`,
          }, request);

          voidWebhook(env, "blacklist.added", {
            title: "🚫 Security Blacklist Entry Created",
            description: `A new ${type.toUpperCase()} blacklist ban was enacted by **${authCtx.username}**.`,
            color: 0xff453a,
            fields: [
              { name: "Type", value: type.toUpperCase(), inline: true },
              { name: "Target", value: `\`${value}\``, inline: true },
              { name: "Reason", value: record.reason || "Administrative ban", inline: false },
            ],
            ownerId: authCtx.ownerId || null,
          });

          return jsonResponse(record);
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to add blacklist entry." }, 500);
        }
      }

      const blacklistDelMatch = url.pathname.match(/^\/api\/admin\/blacklists\/([^/]+)$/);
      if (blacklistDelMatch && request.method === "DELETE") {
        const id = decodeURIComponent(blacklistDelMatch[1]).trim();
        const deleted = await deleteBlacklistRecord(env, id);
        if (!deleted) return jsonResponse({ error: "Blacklist entry not found." }, 404);

        void logActivity(env, {
          type: "blacklist_removed",
          username: authCtx.username,
          status: "info",
          details: `Removed blacklist entry: ${id}`,
        }, request);

        return jsonResponse({ ok: true });
      }

      // --- Reseller Management Endpoints ---
      if (url.pathname === "/api/admin/resellers" && request.method === "GET") {
        const resellers = await getResellers(env, authCtx.ownerId);
        const safe = resellers.map(({ passwordHash: _p, ...rest }) => rest);
        return jsonResponse(safe);
      }

      if (url.pathname === "/api/admin/resellers" && request.method === "POST") {
        try {
          const body = (await request.json()) as Record<string, unknown> & {
            id?: string;
            username: string;
            password?: string;
            notes?: string;
          };
          const mapped = mapResellerBodyFields(body);
          const username = String(body.username || "").trim();
          if (!username) return jsonResponse({ error: "Username is required." }, 400);

          const resellers = await getResellers(env);
          const nowIso = new Date().toISOString();
          let record: ResellerRecord;

          if (body.id) {
            const existing = resellers.find((r) => r.id === body.id);
            if (!existing) return jsonResponse({ error: "Reseller not found." }, 404);
            if (!canAccessOwner(authCtx, existing.ownerId)) {
              return jsonResponse({ error: "Reseller access denied." }, 403);
            }
            let passwordHash = existing.passwordHash;
            if (body.password && String(body.password).trim().length >= 6) {
              passwordHash = await hashPassword(String(body.password).trim());
            }
            record = {
              ...existing,
              username,
              passwordHash,
              balanceCredits: typeof mapped.balanceCredits === "number" ? mapped.balanceCredits : existing.balanceCredits,
              allowedProductIds: Array.isArray(mapped.allowedProductIds) ? mapped.allowedProductIds : existing.allowedProductIds,
              maxKeysPerBatch: Number(mapped.maxKeysPerBatch) || existing.maxKeysPerBatch || 50,
              notes: body.notes !== undefined ? String(body.notes).trim() : existing.notes,
            };
          } else {
            if (!body.password || String(body.password).length < 6) {
              return jsonResponse({ error: "Password must be at least 6 characters." }, 400);
            }
            const dup = resellers.find((r) => r.username.toLowerCase() === username.toLowerCase());
            if (dup) return jsonResponse({ error: "Reseller username already taken." }, 409);

            record = {
              id: crypto.randomUUID(),
              username,
              passwordHash: await hashPassword(String(body.password)),
              balanceCredits: Math.max(0, Number(mapped.balanceCredits) || 0),
              allowedProductIds: Array.isArray(mapped.allowedProductIds) && mapped.allowedProductIds.length > 0 ? mapped.allowedProductIds : ["*"],
              maxKeysPerBatch: Number(mapped.maxKeysPerBatch) || 50,
              notes: body.notes ? String(body.notes).trim() : undefined,
              ownerId: authCtx.ownerId || null,
              createdAt: nowIso,
              lastLoginAt: null,
            };
          }

          await saveResellerRecord(env, record);

          void logActivity(env, {
            type: body.id ? "reseller_updated" : "reseller_created",
            username: authCtx.username,
            status: "success",
            details: `${body.id ? "Updated" : "Created"} reseller ${record.username} (Credits: ${record.balanceCredits})`,
          }, request);

          const { passwordHash: _p, ...safe } = record;
          return jsonResponse(safe);
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to save reseller." }, 500);
        }
      }

      const resellerDelMatch = url.pathname.match(/^\/api\/admin\/resellers\/([^/]+)$/);
      if (resellerDelMatch && request.method === "DELETE") {
        const id = decodeURIComponent(resellerDelMatch[1]).trim();
        const existingList = await getResellers(env);
        const existing = existingList.find((r) => r.id === id);
        if (!existing) return jsonResponse({ error: "Reseller not found." }, 404);
        if (!canAccessOwner(authCtx, existing.ownerId)) {
          return jsonResponse({ error: "Reseller access denied." }, 403);
        }
        const deleted = await deleteResellerRecord(env, id);
        if (!deleted) return jsonResponse({ error: "Reseller not found." }, 404);

        void logActivity(env, {
          type: "reseller_deleted",
          username: authCtx.username,
          status: "warning",
          details: `Deleted reseller account ID: ${id}`,
        }, request);

        return jsonResponse({ ok: true });
      }

      const resellerCreditsMatch = url.pathname.match(/^\/api\/admin\/resellers\/([^/]+)\/credits$/);
      if (resellerCreditsMatch && request.method === "POST") {
        try {
          const id = decodeURIComponent(resellerCreditsMatch[1]).trim();
          const body = (await request.json()) as { amount: number };
          const amount = Number(body.amount) || 0;
          if (amount === 0) return jsonResponse({ error: "Credit adjustment amount cannot be 0." }, 400);

          const resellers = await getResellers(env);
          const reseller = resellers.find((r) => r.id === id);
          if (!reseller) return jsonResponse({ error: "Reseller not found." }, 404);
          if (!canAccessOwner(authCtx, reseller.ownerId)) {
            return jsonResponse({ error: "Reseller access denied." }, 403);
          }

          reseller.balanceCredits = Math.max(0, reseller.balanceCredits + amount);
          await saveResellerRecord(env, reseller);

          void logActivity(env, {
            type: "reseller_credits_adjusted",
            username: authCtx.username,
            status: "info",
            details: `Adjusted credits for ${reseller.username} by ${amount > 0 ? "+" + amount : amount} (New Balance: ${reseller.balanceCredits})`,
          }, request);

          return jsonResponse({ ok: true, balanceCredits: reseller.balanceCredits, username: reseller.username });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to adjust credits." }, 500);
        }
      }

      // --- Subscription Freeze & Compensation Endpoints ---
      if (url.pathname === "/api/admin/subscriptions/freeze-status" && request.method === "GET") {
        const target = url.searchParams.get("productId") || "*";
        const state = ((await getAppSetting<FreezeStateRecord>(env, freezeStateKey(authCtx, target), env.CATALOG_KV)) || { isFrozen: false, targetProductId: target });
        return jsonResponse(state);
      }

      if (url.pathname === "/api/admin/subscriptions/freeze" && request.method === "POST") {
        try {
          const body = (await request.json().catch(() => ({}))) as {
            targetProductId?: string;
            action: "freeze" | "unfreeze";
            notes?: string;
          };
          let target = String(body.targetProductId || "").trim();
          if (!target || target === "*") {
            // Product and key lists below are tenant-scoped, so "*" means "all of mine" for a tenant.
            target = "*";
          } else {
            const product = await findProductForAuth(env, authCtx, target);
            try {
              assertProductAccess(authCtx, product);
            } catch (err) {
              const safe = safeClientError(err);
              return jsonResponse({ error: safe.error }, safe.status);
            }
            target = product!.id;
          }
          const action = body.action || "freeze";
          const nowIso = new Date().toISOString();

          let freezeState = ((await getAppSetting<FreezeStateRecord>(env, freezeStateKey(authCtx, target), env.CATALOG_KV)) || { isFrozen: false, targetProductId: target });

          if (action === "freeze") {
            if (freezeState.isFrozen) {
              return jsonResponse({ ok: true, message: "Subscriptions are already frozen.", freezeState });
            }
            freezeState = {
              isFrozen: true,
              frozenAt: nowIso,
              targetProductId: target,
              notes: body.notes || "System maintenance pause",
            };
            await saveAppSetting(env, freezeStateKey(authCtx, target), freezeState, env.CATALOG_KV);

            const products = await getProducts(env, isSuperAdmin(authCtx) ? null : authCtx.ownerId);
            for (const p of products) {
              if (target === "*" || p.id === target || p.slug === target) {
                p.isPaused = true;
                p.pausedAt = nowIso;
              }
            }
            await saveProducts(env, products);

            void logActivity(env, {
              type: "subscriptions_frozen",
              username: authCtx.username,
              productId: target === "*" ? null : target,
              status: "warning",
              details: `Frozen active subscriptions for ${target} at ${nowIso}`,
            }, request);

            voidWebhook(env, "subscriptions.frozen", {
              title: "❄️ Subscriptions Frozen (Maintenance Mode)",
              description: `Subscription countdown timers for product \`${target}\` have been frozen.`,
              color: 0x3a86ff,
              fields: [
                { name: "Product", value: target, inline: true },
                { name: "Initiated By", value: authCtx.username, inline: true },
                { name: "Reason", value: body.notes || "System maintenance", inline: false },
              ],
              ownerId: authCtx.ownerId || null,
            });

            return jsonResponse({ ok: true, action: "freeze", freezeState });
          } else {
            if (!freezeState.isFrozen || !freezeState.frozenAt) {
              return jsonResponse({ ok: true, message: "Subscriptions are not currently frozen.", freezeState });
            }

            const frozenMs = Date.parse(freezeState.frozenAt);
            const nowMs = Date.now();
            const elapsedHours = !Number.isNaN(frozenMs) && nowMs > frozenMs ? (nowMs - frozenMs) / (3600 * 1000) : 0;

            let keysExtended = 0;
            if (elapsedHours > 0) {
              const keys = await listAllLicenseKeys(env, isSuperAdmin(authCtx) ? null : authCtx.ownerId);
              for (const k of keys) {
                if (k.status === "active" && k.expiresAt && !isLifetimeExpiry(k.expiresAt)) {
                  if (target === "*" || k.productId === target) {
                    const origExpMs = Date.parse(k.expiresAt);
                    if (!Number.isNaN(origExpMs)) {
                      k.expiresAt = new Date(origExpMs + elapsedHours * 3600 * 1000).toISOString();
                      await saveLicenseKey(env, k);
                      keysExtended++;

                      if (k.usedBy) {
                        const u = await loadUserByKey(env, `user:${k.usedBy.toLowerCase()}`);
                        if (u) {
                          const ents = normalizeEntitlements(u.entitlements);
                          for (const ent of ents) {
                            if (ent.productId === k.productId) {
                              ent.expiresAt = k.expiresAt;
                            }
                          }
                          u.entitlements = ents;
                          await saveUserRecord(env, u);
                        }
                      }
                    }
                  }
                }
              }
            }

            const products = await getProducts(env, isSuperAdmin(authCtx) ? null : authCtx.ownerId);
            for (const p of products) {
              if (target === "*" || p.id === target || p.slug === target) {
                p.isPaused = false;
                p.pausedAt = null;
              }
            }
            await saveProducts(env, products);

            freezeState.isFrozen = false;
            freezeState.frozenAt = null;
            await saveAppSetting(env, freezeStateKey(authCtx, target), freezeState, env.CATALOG_KV);

            void logActivity(env, {
              type: "subscriptions_unfrozen",
              username: authCtx.username,
              productId: target === "*" ? null : target,
              status: "success",
              details: `Unfrozen subscriptions for ${target}. Extended ${keysExtended} keys by ${elapsedHours.toFixed(2)}h`,
            }, request);

            return jsonResponse({
              ok: true,
              action: "unfreeze",
              keysExtended,
              elapsedHours: parseFloat(elapsedHours.toFixed(2)),
              freezeState,
            });
          }
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to toggle subscription freeze" }, 500);
        }
      }

      if (url.pathname === "/api/admin/subscriptions/compensate" && request.method === "POST") {
        try {
          const body = (await request.json().catch(() => ({}))) as {
            targetProductId?: string;
            addHours: number;
            notes?: string;
          };
          let target = String(body.targetProductId || "").trim();
          if (!target || target === "*") {
            // Product and key lists below are tenant-scoped, so "*" means "all of mine" for a tenant.
            target = "*";
          } else {
            const product = await findProductForAuth(env, authCtx, target);
            try {
              assertProductAccess(authCtx, product);
            } catch (err) {
              const safe = safeClientError(err);
              return jsonResponse({ error: safe.error }, safe.status);
            }
            target = product!.id;
          }
          const addHours = Number(body.addHours) || 0;
          if (addHours <= 0) {
            return jsonResponse({ error: "addHours must be a positive number." }, 400);
          }

          const addMs = addHours * 3600 * 1000;
          const allKeys = await listAllLicenseKeys(env, isSuperAdmin(authCtx) ? null : authCtx.ownerId);
          let compensatedCount = 0;

          for (const k of allKeys) {
            if (k.status === "active" && k.expiresAt && !isLifetimeExpiry(k.expiresAt)) {
              if (target === "*" || k.productId === target) {
                const expMs = Date.parse(k.expiresAt);
                if (!Number.isNaN(expMs)) {
                  k.expiresAt = new Date(expMs + addMs).toISOString();
                  if (k.durationHours != null) {
                    k.durationHours += addHours;
                  } else if (k.durationDays != null) {
                    k.durationHours = (k.durationDays * 24) + addHours;
                  }
                  if (k.durationHours != null) {
                    k.durationDays = k.durationHours / 24;
                  }
                  await saveLicenseKey(env, k);
                  compensatedCount++;

                  if (k.usedBy) {
                    const u = await loadUserByKey(env, `user:${k.usedBy.toLowerCase()}`);
                    if (u) {
                      const ents = normalizeEntitlements(u.entitlements);
                      for (const ent of ents) {
                        if (ent.productId === k.productId) {
                          ent.expiresAt = k.expiresAt;
                        }
                      }
                      u.entitlements = ents;
                      await saveUserRecord(env, u);
                    }
                  }
                }
              }
            }
          }

          void logActivity(env, {
            type: "subscriptions_compensated",
            username: authCtx.username,
            productId: target === "*" ? null : target,
            status: "success",
            details: `Compensated +${addHours} hours across ${compensatedCount} active keys for ${target}`,
          }, request);

          voidWebhook(env, "subscriptions.compensated", {
            title: "🎁 Subscription Time Compensation Granted",
            description: `Granted **+${addHours} hours** time extension to all active subscribed users for \`${target}\`.`,
            color: 0x30d158,
            fields: [
              { name: "Product", value: target, inline: true },
              { name: "Added Time", value: `+${addHours} Hours (${(addHours/24).toFixed(1)} Days)`, inline: true },
              { name: "Affected Licenses", value: String(compensatedCount), inline: true },
              { name: "Authorized By", value: authCtx.username, inline: false },
            ],
            ownerId: authCtx.ownerId || null,
          });

          return jsonResponse({
            ok: true,
            compensatedCount,
            addHours,
            targetProductId: target,
            message: `Successfully credited +${addHours} hours to ${compensatedCount} active licenses.`,
          });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "Failed to compensate subscriptions" }, 500);
        }
      }

      // --- SDK Snippet Generator Endpoint ---
      if (url.pathname === "/api/admin/sdk" && request.method === "GET") {
        const lang = (url.searchParams.get("lang") || "cpp").toLowerCase();
        const pId = url.searchParams.get("productId") || "app_demo";
        const owner = authCtx.ownerId || "legacy";
        const host = GATEWAY_HOST;

        const snippets: Record<string, string> = {
          cpp: `// ============================================================================
// OpelaAuth Native C++ SDK (ONP Protocol)
// Download Complete SDK (.zip): https://${host}/downloads/OpelaAuth-CPP-SDK.zip
// ============================================================================
#include <iostream>
#include <opela/onp.hpp>

// Link required system libraries
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

int main() {
    // 1. Configure OpelaAuth ONP Client
    Opela::Config config;
    config.host = L"${host}";
    config.port = INTERNET_DEFAULT_HTTPS_PORT;
    config.path = L"/ws";
    config.ownerId = "${owner}";
    config.appId = "${pId}";
    config.version = "1.0.0";

    Opela::Client client(config);

    // 2. Connect & complete zero-knowledge ONP Handshake
    std::string err;
    if (!client.Connect(err)) {
        std::cerr << "[-] Connection failed: " << err << std::endl;
        return 1;
    }
    std::cout << "[+] Connected to OpelaAuth Gateway!" << std::endl;

    // 3. Authenticate License Key
    std::string licenseKey = "YOUR-LICENSE-KEY";
    auto auth = client.AuthenticateKey(licenseKey);
    if (!auth.success) {
        std::cerr << "[-] Authentication failed: " << auth.errorMessage << std::endl;
        return 1;
    }

    std::cout << "[+] Logged in: " << auth.username << std::endl;
    std::cout << "[+] Status: " << auth.status << " | VIP: " << (auth.isVip ? "Yes" : "No") << std::endl;
    std::cout << "[+] Expires: " << auth.expiresAt << std::endl;

    // 4. Send Periodic Heartbeat to maintain active session
    client.Heartbeat(err);

    // Run your application...
    client.Disconnect();
    return 0;
}`,
          csharp: unsupportedSdkNote("C#", "//"),
          python: unsupportedSdkNote("Python", "#"),
          rust: unsupportedSdkNote("Rust", "//"),
        };

        const code = snippets[lang] || snippets.cpp;
        return jsonResponse({
          ok: true,
          gatewayHost: host,
          ownerId: authCtx.ownerId || null,
          snippets,
          language: lang,
          productId: pId,
          code,
        });
      }

        return jsonResponse({ error: "Endpoint not found" }, 404);
      } catch (err) {
        console.error("[Admin API Unhandled Exception]", err);
        const safe = safeClientError(err);
        return jsonResponse({ error: safe.error }, safe.status);
      }
    }

    // --- Serve Admin SPA ---
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return jsonResponse({ error: "Not found" }, 404);
}
