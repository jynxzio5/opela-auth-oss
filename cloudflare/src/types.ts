/** Shared domain types for OpelaAuth Worker. */

export interface ProductFeatures {
  news: boolean;
  compatibilityNotice: boolean;
  serviceStatus: boolean;
  updateStatus: boolean;
  /** Watch Steam depot and auto-pause on new build (requires appId). */
  steamAutoPause: boolean;
  minVersionGate: boolean;
  /** Allow product-specific build files (executables, dependencies, config). */
  customFiles: boolean;
}

/** Defaults for newly created products in the panel (Steam pause / custom files are opt-in). */
export const DEFAULT_PRODUCT_FEATURES: ProductFeatures = {
  news: true,
  compatibilityNotice: true,
  serviceStatus: true,
  updateStatus: true,
  steamAutoPause: false,
  minVersionGate: true,
  customFiles: false,
};

/** Legacy rows with no featuresJson keep prior behavior (including Steam watch when appId set). */
export const LEGACY_PRODUCT_FEATURES: ProductFeatures = {
  news: true,
  compatibilityNotice: true,
  serviceStatus: true,
  updateStatus: true,
  steamAutoPause: true,
  minVersionGate: true,
  customFiles: true,
};

export interface CatalogProduct {
  id: string;
  name: string;
  slug: string;
  description: string;
  imageUrl?: string | null;
  appId?: string | null;
  artUrl?: string | null;
  isFeatured: boolean;
  isPaused: boolean;
  pausedAt?: string | null;
  sortOrder: number;
  version: string;
  badge?: string | null;
  serviceStatus?: string | null;
  updateStatus?: string | null;
  lastUpdate?: string | null;
  news?: string | null;
  compatibilityNotice?: string | null;
  steamBuildId?: string | null;
  ownerId?: string | null;
  sellerId?: string | null;
  minVersion?: string | null;
  downloadUrl?: string | null;
  createdAt?: string;
  updatedAt?: string;
  allowedChecksums?: string[];
  enforceIntegrity?: boolean;
  features: ProductFeatures;
}

export function normalizeProductFeatures(raw: unknown, opts?: { legacy?: boolean }): ProductFeatures {
  const base = { ...(opts?.legacy ? LEGACY_PRODUCT_FEATURES : DEFAULT_PRODUCT_FEATURES) };
  if (!raw || typeof raw !== "object") return base;
  const o = raw as Record<string, unknown>;
  return {
    news: o.news !== undefined ? Boolean(o.news) : base.news,
    compatibilityNotice: o.compatibilityNotice !== undefined ? Boolean(o.compatibilityNotice) : base.compatibilityNotice,
    serviceStatus: o.serviceStatus !== undefined ? Boolean(o.serviceStatus) : base.serviceStatus,
    updateStatus: o.updateStatus !== undefined ? Boolean(o.updateStatus) : base.updateStatus,
    steamAutoPause: o.steamAutoPause !== undefined ? Boolean(o.steamAutoPause) : base.steamAutoPause,
    minVersionGate: o.minVersionGate !== undefined ? Boolean(o.minVersionGate) : base.minVersionGate,
    customFiles: o.customFiles !== undefined ? Boolean(o.customFiles) : base.customFiles,
  };
}

/** Strip disabled feature fields for loader / public product payloads. */
export function applyFeatureScopes(p: CatalogProduct): CatalogProduct {
  const f = p.features || DEFAULT_PRODUCT_FEATURES;
  return {
    ...p,
    features: f,
    news: f.news ? p.news ?? null : null,
    compatibilityNotice: f.compatibilityNotice ? p.compatibilityNotice ?? null : null,
    serviceStatus: f.serviceStatus ? p.serviceStatus ?? null : null,
    updateStatus: f.updateStatus ? p.updateStatus ?? null : null,
    minVersion: f.minVersionGate ? p.minVersion ?? null : null,
  };
}
