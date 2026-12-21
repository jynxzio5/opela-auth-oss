/**
 * Admin product route helpers (extracted from worker monolith).
 */
export {
  deleteProduct,
  getProducts,
  isSteamWatchEnabled,
  normalizeProduct,
  saveProducts,
  toPublicProduct,
} from "../db/products.js";
export { checkSteamUpdateForProduct } from "../steam/watcher.js";
