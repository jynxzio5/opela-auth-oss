export interface ResellerRecord {
  id: string;
  username: string;
  passwordHash: string;
  balanceCredits: number;
  allowedProductIds: string[];
  maxKeysPerBatch: number;
  notes?: string;
  ownerId?: string | null;
  createdAt: string;
  lastLoginAt?: string | null;
}

export type ResellersEnv = {
  DB: D1Database;
  CATALOG_KV: KVNamespace;
};

export async function getResellers(env: ResellersEnv, ownerId?: string | null): Promise<ResellerRecord[]> {
  try {
    if (env.DB) {
      try {
        const query = ownerId
          ? "SELECT * FROM resellers WHERE ownerId = ? ORDER BY createdAt DESC"
          : "SELECT * FROM resellers ORDER BY createdAt DESC";
        const stmt = ownerId ? env.DB.prepare(query).bind(ownerId) : env.DB.prepare(query);
        const { results } = await stmt.all<Record<string, unknown>>();
        if (results && results.length > 0) {
          return results.map((r) => {
            let allowed: string[] = ["*"];
            if (typeof r.allowedProductIds === "string") {
              try { allowed = JSON.parse(r.allowedProductIds); } catch { /* keep default */ }
            }
            return {
              id: String(r.id),
              username: String(r.username),
              passwordHash: String(r.passwordHash || ""),
              balanceCredits: Number(r.balanceCredits) || 0,
              allowedProductIds: Array.isArray(allowed) ? allowed : ["*"],
              maxKeysPerBatch: Number(r.maxKeysPerBatch) || 50,
              notes: r.notes ? String(r.notes) : undefined,
              ownerId: r.ownerId ? String(r.ownerId) : null,
              createdAt: String(r.createdAt),
              lastLoginAt: r.lastLoginAt ? String(r.lastLoginAt) : null,
            };
          });
        }
      } catch { /* fall through to KV */ }
    }
    const kvList = ((await env.CATALOG_KV.get("resellers:list", "json")) || []) as ResellerRecord[];
    if (Array.isArray(kvList)) {
      if (ownerId) return kvList.filter((r) => r.ownerId === ownerId);
      return kvList;
    }
    return [];
  } catch {
    return [];
  }
}

export async function saveResellerRecord(env: ResellersEnv, record: ResellerRecord): Promise<void> {
  if (env.DB) {
    try {
      await env.DB.prepare(
        `INSERT INTO resellers (id, username, passwordHash, balanceCredits, allowedProductIds, maxKeysPerBatch, notes, ownerId, createdAt, lastLoginAt)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           username = excluded.username,
           passwordHash = excluded.passwordHash,
           balanceCredits = excluded.balanceCredits,
           allowedProductIds = excluded.allowedProductIds,
           maxKeysPerBatch = excluded.maxKeysPerBatch,
           notes = excluded.notes,
           ownerId = excluded.ownerId,
           lastLoginAt = excluded.lastLoginAt`,
      ).bind(
        record.id,
        record.username.toLowerCase(),
        record.passwordHash,
        record.balanceCredits,
        JSON.stringify(record.allowedProductIds || ["*"]),
        record.maxKeysPerBatch || 50,
        record.notes || null,
        record.ownerId || null,
        record.createdAt,
        record.lastLoginAt || null,
      ).run();
    } catch { /* ignore; KV backup below */ }
  }
  const list = await getResellers(env);
  const idx = list.findIndex((r) => r.id === record.id || r.username.toLowerCase() === record.username.toLowerCase());
  if (idx !== -1) list[idx] = record;
  else list.unshift(record);
  try {
    await env.CATALOG_KV.put("resellers:list", JSON.stringify(list));
  } catch (kvErr) {
    console.warn("[saveResellerRecord KV put quota warning, D1 persisted]", kvErr);
  }
}

export async function deleteResellerRecord(env: ResellersEnv, id: string): Promise<boolean> {
  if (env.DB) {
    try {
      await env.DB.prepare("DELETE FROM resellers WHERE id = ?").bind(id).run();
    } catch { /* ignore */ }
  }
  const list = await getResellers(env);
  const filtered = list.filter((r) => r.id !== id);
  if (filtered.length !== list.length) {
    try {
      await env.CATALOG_KV.put("resellers:list", JSON.stringify(filtered));
    } catch (kvErr) {
      console.warn("[deleteResellerRecord KV put quota warning, D1 persisted]", kvErr);
    }
    return true;
  }
  return false;
}

export function resellerCanSellProduct(reseller: ResellerRecord, productId: string): boolean {
  const allowed = reseller.allowedProductIds || [];
  if (allowed.includes("*")) return true;
  const pid = productId.trim().toLowerCase();
  return allowed.some((a) => a.trim().toLowerCase() === pid);
}

/**
 * Validate reseller key generation against allowlist, batch cap, and credits.
 * Returns the reseller record to mutate (caller must persist after deducting).
 */
export async function assertResellerKeyQuota(
  env: ResellersEnv,
  username: string,
  productId: string,
  count: number,
): Promise<{ ok: true; reseller: ResellerRecord } | { ok: false; error: string; status: number }> {
  const resellers = await getResellers(env);
  const reseller = resellers.find((r) => r.username.toLowerCase() === username.toLowerCase());
  if (!reseller) {
    return { ok: false, error: "Reseller account not found.", status: 403 };
  }
  if (!resellerCanSellProduct(reseller, productId)) {
    return { ok: false, error: "Product not in reseller allowlist.", status: 403 };
  }
  // The allowlist may be "*", which means every product of the reseller's own developer.
  const product = reseller.ownerId
    ? await env.DB.prepare("SELECT id FROM products WHERE (id = ? OR slug = ?) AND ownerId = ?")
      .bind(productId, productId, reseller.ownerId).first()
    : null;
  if (!product) {
    return { ok: false, error: "Product not found.", status: 404 };
  }
  const maxBatch = Math.max(1, reseller.maxKeysPerBatch || 50);
  if (count > maxBatch) {
    return { ok: false, error: `Batch exceeds reseller maxKeysPerBatch (${maxBatch}).`, status: 400 };
  }
  if (reseller.balanceCredits < count) {
    return {
      ok: false,
      error: `Insufficient credits. Need ${count}, have ${reseller.balanceCredits}.`,
      status: 402,
    };
  }
  return { ok: true, reseller };
}

/** Atomically take credits; false when the balance is too low, even under concurrent requests. */
export async function reserveResellerCredits(env: ResellersEnv, resellerId: string, count: number): Promise<boolean> {
  const res = await env.DB.prepare(
    "UPDATE resellers SET balanceCredits = balanceCredits - ? WHERE id = ? AND balanceCredits >= ?",
  ).bind(count, resellerId, count).run();
  return (res.meta?.changes ?? 0) > 0;
}

/** Return credits for keys that could not be created. */
export async function refundResellerCredits(env: ResellersEnv, resellerId: string, count: number): Promise<void> {
  if (count <= 0) return;
  await env.DB.prepare("UPDATE resellers SET balanceCredits = balanceCredits + ? WHERE id = ?")
    .bind(count, resellerId).run();
}

/** Map SPA field aliases to API fields. */
export function mapResellerBodyFields(body: Record<string, unknown>): {
  balanceCredits?: number;
  allowedProductIds?: string[];
  maxKeysPerBatch?: number;
} {
  const out: {
    balanceCredits?: number;
    allowedProductIds?: string[];
    maxKeysPerBatch?: number;
  } = {};

  if (typeof body.balanceCredits === "number") {
    out.balanceCredits = body.balanceCredits;
  } else if (typeof body.initialCredits === "number") {
    out.balanceCredits = body.initialCredits;
  }

  if (Array.isArray(body.allowedProductIds)) {
    out.allowedProductIds = body.allowedProductIds.map(String);
  } else if (Array.isArray(body.allowedProducts)) {
    out.allowedProductIds = body.allowedProducts.map(String);
  }

  if (typeof body.maxKeysPerBatch === "number") {
    out.maxKeysPerBatch = body.maxKeysPerBatch;
  }

  return out;
}
