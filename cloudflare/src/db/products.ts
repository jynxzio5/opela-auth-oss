import {
  CatalogProduct,
  DEFAULT_PRODUCT_FEATURES,
  applyFeatureScopes,
  normalizeProductFeatures,
} from "../types.js";

export type ProductsEnv = {
  DB: D1Database;
};

function steamArtUrl(appId: string): string {
  return `https://cdn.cloudflare.steamstatic.com/steam/apps/${appId.trim()}/header.jpg`;
}

export function resolveArtUrl(p: { appId?: string | null; imageUrl?: string | null; artUrl?: string | null }): string | null {
  if (p.artUrl && String(p.artUrl).trim()) return String(p.artUrl).trim();
  if (p.imageUrl && String(p.imageUrl).trim()) return String(p.imageUrl).trim();
  if (p.appId && String(p.appId).trim()) return steamArtUrl(String(p.appId));
  return null;
}

export function normalizeProduct(raw: Partial<CatalogProduct> & { features?: unknown }, index: number): CatalogProduct {
  const name = (raw.name || "").trim() || "Untitled Product";
  const slug = (raw.slug || raw.id || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "") || `product-${index + 1}`;
  const id = (raw.id || slug).trim();
  const appId = raw.appId != null ? String(raw.appId).trim() || null : null;
  const imageUrl = raw.imageUrl != null ? String(raw.imageUrl).trim() || null : null;
  const artUrl = resolveArtUrl({ appId, imageUrl });
  const now = new Date().toISOString();
  const features = normalizeProductFeatures(
    raw.features,
    { legacy: raw.features == null },
  );

  // steamAutoPause requires appId
  if (!appId) features.steamAutoPause = false;

  return {
    id,
    name,
    slug,
    description: (raw.description || "").trim(),
    imageUrl,
    appId,
    artUrl,
    isFeatured: Boolean(raw.isFeatured),
    isPaused: Boolean(raw.isPaused),
    pausedAt: Boolean(raw.isPaused) ? (typeof raw.pausedAt === "string" ? raw.pausedAt : now) : null,
    sortOrder: typeof raw.sortOrder === "number" && !Number.isNaN(raw.sortOrder) ? raw.sortOrder : index + 1,
    version: (raw.version || "1.0.0").trim(),
    badge: raw.badge != null ? String(raw.badge).trim() || null : null,
    serviceStatus: features.serviceStatus
      ? (raw.serviceStatus || "Operational").trim()
      : null,
    updateStatus: features.updateStatus
      ? (raw.updateStatus || "Up to date").trim()
      : null,
    lastUpdate: (raw.lastUpdate || "Today at 04:12").trim(),
    news: features.news
      ? (raw.news != null ? String(raw.news).trim() : `Dear ${name} customer\nPlease use Medal.tv\nPlay safe and have fun`)
      : null,
    compatibilityNotice: features.compatibilityNotice
      ? (raw.compatibilityNotice != null
        ? String(raw.compatibilityNotice).trim()
        : "All good, ready to start\nYour system is compatible with our software, have fun !")
      : null,
    steamBuildId: raw.steamBuildId != null ? String(raw.steamBuildId).trim() || null : null,
    ownerId: raw.ownerId != null ? String(raw.ownerId).trim() || null : null,
    sellerId: raw.sellerId != null ? String(raw.sellerId).trim() || null : null,
    minVersion: features.minVersionGate
      ? (raw.minVersion != null ? String(raw.minVersion).trim() || null : null)
      : null,
    downloadUrl: raw.downloadUrl != null ? String(raw.downloadUrl).trim() || null : null,
    createdAt: raw.createdAt || now,
    updatedAt: now,
    allowedChecksums: Array.isArray(raw.allowedChecksums) ? raw.allowedChecksums.map(String) : [],
    enforceIntegrity: Boolean(raw.enforceIntegrity),
    features,
  };
}

export function toPublicProduct(p: CatalogProduct): CatalogProduct {
  return applyFeatureScopes({
    ...p,
    artUrl: resolveArtUrl(p),
  });
}

function parseFeaturesJson(raw: unknown): unknown {
  if (raw == null) return null;
  if (typeof raw === "object") return raw;
  if (typeof raw === "string" && raw.trim()) {
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }
  return null;
}

export async function getProducts(env: ProductsEnv, ownerId?: string | null): Promise<CatalogProduct[]> {
  let query = "SELECT * FROM products";
  const params: unknown[] = [];
  if (ownerId) {
    query += " WHERE ownerId = ?";
    params.push(ownerId);
  }
  query += " ORDER BY sortOrder ASC";
  const stmt = env.DB.prepare(query);
  const { results } = params.length > 0
    ? await stmt.bind(...params).all<Record<string, unknown>>()
    : await stmt.all<Record<string, unknown>>();
  return (results || []).map((row, i) => normalizeProduct({
    id: String(row.id),
    name: String(row.name),
    slug: String(row.slug),
    description: String(row.description || ""),
    imageUrl: row.imageUrl ? String(row.imageUrl) : null,
    appId: row.appId ? String(row.appId) : null,
    artUrl: row.artUrl ? String(row.artUrl) : null,
    isFeatured: Boolean(row.isFeatured),
    isPaused: Boolean(row.isPaused),
    pausedAt: row.pausedAt ? String(row.pausedAt) : null,
    sortOrder: Number(row.sortOrder) || i + 1,
    version: String(row.version || "1.0.0"),
    badge: row.badge ? String(row.badge) : null,
    serviceStatus: row.serviceStatus ? String(row.serviceStatus) : null,
    updateStatus: row.updateStatus ? String(row.updateStatus) : null,
    lastUpdate: String(row.lastUpdate || "Today at 04:12"),
    news: row.news ? String(row.news) : null,
    compatibilityNotice: row.compatibilityNotice ? String(row.compatibilityNotice) : null,
    steamBuildId: row.steamBuildId ? String(row.steamBuildId) : null,
    ownerId: row.ownerId ? String(row.ownerId) : null,
    sellerId: row.sellerId ? String(row.sellerId) : null,
    minVersion: row.minVersion ? String(row.minVersion) : null,
    downloadUrl: row.downloadUrl ? String(row.downloadUrl) : null,
    createdAt: row.createdAt ? String(row.createdAt) : undefined,
    updatedAt: row.updatedAt ? String(row.updatedAt) : undefined,
    features: parseFeaturesJson(row.featuresJson) as CatalogProduct["features"] | undefined,
  }, i));
}

export async function saveProducts(env: ProductsEnv, products: CatalogProduct[]): Promise<void> {
  for (const p of products) {
    const features = normalizeProductFeatures(p.features);
    if (!p.appId) features.steamAutoPause = false;
    await env.DB.prepare(`
      INSERT INTO products (
        id, name, slug, description, imageUrl, appId, artUrl, isFeatured, isPaused, pausedAt,
        sortOrder, version, badge, serviceStatus, updateStatus, lastUpdate,
        news, compatibilityNotice, steamBuildId, ownerId, sellerId, minVersion, downloadUrl,
        featuresJson, createdAt, updatedAt
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        name = excluded.name,
        slug = excluded.slug,
        description = excluded.description,
        imageUrl = excluded.imageUrl,
        appId = excluded.appId,
        artUrl = excluded.artUrl,
        isFeatured = excluded.isFeatured,
        isPaused = excluded.isPaused,
        pausedAt = excluded.pausedAt,
        sortOrder = excluded.sortOrder,
        version = excluded.version,
        badge = excluded.badge,
        serviceStatus = excluded.serviceStatus,
        updateStatus = excluded.updateStatus,
        lastUpdate = excluded.lastUpdate,
        news = excluded.news,
        compatibilityNotice = excluded.compatibilityNotice,
        steamBuildId = excluded.steamBuildId,
        ownerId = COALESCE(excluded.ownerId, products.ownerId),
        sellerId = COALESCE(excluded.sellerId, products.sellerId),
        minVersion = excluded.minVersion,
        downloadUrl = excluded.downloadUrl,
        featuresJson = excluded.featuresJson,
        updatedAt = excluded.updatedAt
    `).bind(
      p.id,
      p.name,
      p.slug,
      p.description || "",
      p.imageUrl || null,
      p.appId || null,
      p.artUrl || null,
      p.isFeatured ? 1 : 0,
      p.isPaused ? 1 : 0,
      p.pausedAt || null,
      p.sortOrder,
      p.version || "1.0.0",
      p.badge || null,
      p.serviceStatus || null,
      p.updateStatus || null,
      p.lastUpdate || "Today at 04:12",
      p.news || null,
      p.compatibilityNotice || null,
      p.steamBuildId || null,
      p.ownerId || null,
      p.sellerId || null,
      p.minVersion || null,
      p.downloadUrl || null,
      JSON.stringify(features),
      p.createdAt || new Date().toISOString(),
      p.updatedAt || new Date().toISOString(),
    ).run();
  }
}

export async function deleteProduct(env: ProductsEnv, productId: string): Promise<void> {
  await env.DB.prepare("DELETE FROM products WHERE id = ?").bind(productId).run();
}

export function isSteamWatchEnabled(p: CatalogProduct): boolean {
  return Boolean(p.features?.steamAutoPause && p.appId && !p.isPaused);
}
