import type { CatalogProduct } from "../types.js";

export type SteamCheckResult = {
  updated: boolean;
  oldBuildId: string | null;
  newBuildId: string | null;
  error?: string;
};

export type SteamWatcherDeps = {
  // Worker logActivity is wider; keep this loose to avoid coupling Env.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  logActivity: (env: any, entry: {
    type: string;
    username: string;
    productId: string;
    status: string;
    details: string;
  }, request?: any) => Promise<void> | void;
};

/**
 * Poll SteamCMD API for depot buildid. On change, pause the product in-place.
 * Caller persists products when dirty.
 */
export async function checkSteamUpdateForProduct(
  env: unknown,
  product: CatalogProduct,
  deps: SteamWatcherDeps,
): Promise<SteamCheckResult> {
  if (!product.appId) {
    return { updated: false, oldBuildId: null, newBuildId: null, error: "No Steam App ID configured" };
  }
  if (!product.features?.steamAutoPause) {
    return { updated: false, oldBuildId: product.steamBuildId || null, newBuildId: null, error: "steamAutoPause disabled" };
  }

  try {
    const res = await fetch(`https://api.steamcmd.net/v1/info/${product.appId}`);
    if (!res.ok) {
      return {
        updated: false,
        oldBuildId: product.steamBuildId || null,
        newBuildId: null,
        error: `Steam API returned status ${res.status}`,
      };
    }

    const data = (await res.json()) as Record<string, any>;
    const appData = data?.data?.[product.appId];
    const newBuildId = appData?.depots?.branches?.public?.buildid
      ? String(appData.depots.branches.public.buildid)
      : null;

    if (!newBuildId) {
      return {
        updated: false,
        oldBuildId: product.steamBuildId || null,
        newBuildId: null,
        error: "No public build ID found in Steam response",
      };
    }

    const oldBuildId = product.steamBuildId || null;

    if (!oldBuildId) {
      product.steamBuildId = newBuildId;
      product.updatedAt = new Date().toISOString();
      return { updated: false, oldBuildId: null, newBuildId };
    }

    if (newBuildId === oldBuildId) {
      return { updated: false, oldBuildId, newBuildId };
    }

    const nowIso = new Date().toISOString();
    console.log(`[SteamWatcher] UPDATE DETECTED for ${product.name}! Build ${oldBuildId} → ${newBuildId}`);

    product.isPaused = true;
    product.pausedAt = nowIso;
    product.steamBuildId = newBuildId;
    if (product.features?.updateStatus) {
      product.updateStatus = "App Updated — Paused";
    }
    product.lastUpdate = nowIso;
    product.updatedAt = nowIso;

    void deps.logActivity(env, {
      type: "product_status_toggled",
      username: "SYSTEM:SteamWatcher",
      productId: product.id,
      status: "success",
      details: `Auto-paused "${product.name}" — Steam build changed: ${oldBuildId} → ${newBuildId}`,
    });

    return { updated: true, oldBuildId, newBuildId };
  } catch (err: any) {
    return {
      updated: false,
      oldBuildId: product.steamBuildId || null,
      newBuildId: null,
      error: err?.message || String(err),
    };
  }
}
