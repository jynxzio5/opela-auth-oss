-- OpelaAuth enterprise schema (idempotent). Apply with:
--   npx wrangler d1 migrations apply opela-auth-db --remote

CREATE TABLE IF NOT EXISTS products (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  description TEXT,
  imageUrl TEXT,
  appId TEXT,
  artUrl TEXT,
  isFeatured INTEGER DEFAULT 0,
  isPaused INTEGER DEFAULT 0,
  pausedAt TEXT,
  sortOrder INTEGER DEFAULT 0,
  version TEXT,
  badge TEXT,
  serviceStatus TEXT,
  updateStatus TEXT,
  lastUpdate TEXT,
  news TEXT,
  compatibilityNotice TEXT,
  steamBuildId TEXT,
  ownerId TEXT,
  sellerId TEXT,
  minVersion TEXT,
  downloadUrl TEXT,
  createdAt TEXT,
  updatedAt TEXT,
  dataJson TEXT
);

CREATE INDEX IF NOT EXISTS idx_products_owner ON products(ownerId);
CREATE INDEX IF NOT EXISTS idx_products_slug ON products(slug);

CREATE TABLE IF NOT EXISTS license_keys (
  key TEXT PRIMARY KEY,
  keyId TEXT,
  productId TEXT,
  keyType TEXT,
  status TEXT DEFAULT 'unused',
  maxDevices INTEGER DEFAULT 1,
  usedCount INTEGER DEFAULT 0,
  usedBy TEXT,
  deviceHwid TEXT,
  boundIp TEXT,
  lastIp TEXT,
  isVip INTEGER DEFAULT 0,
  expiresAt TEXT,
  durationHours REAL,
  durationDays REAL,
  customDays REAL,
  customHours REAL,
  activatedAt TEXT,
  lastUsedAt TEXT,
  notes TEXT,
  batchId TEXT,
  createdAt TEXT,
  dataJson TEXT
);

CREATE INDEX IF NOT EXISTS idx_license_keys_product ON license_keys(productId);
CREATE INDEX IF NOT EXISTS idx_license_keys_status ON license_keys(status);

CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY,
  userRef TEXT,
  passwordHash TEXT,
  role TEXT DEFAULT 'User',
  status TEXT DEFAULT 'active',
  isGuest INTEGER DEFAULT 0,
  boundHwid TEXT,
  boundIp TEXT,
  boundDeviceId TEXT,
  activeSessionToken TEXT,
  lastLoginAt TEXT,
  lastHeartbeatAt TEXT,
  totalPlaySeconds INTEGER DEFAULT 0,
  playSessionStartedAt TEXT,
  ownerId TEXT,
  createdAt TEXT,
  dataJson TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  userRef TEXT,
  username TEXT,
  key TEXT,
  productId TEXT,
  role TEXT,
  hwid TEXT,
  deviceId TEXT,
  ip TEXT,
  createdAt TEXT,
  lastHeartbeatAt TEXT,
  expiresAt TEXT,
  dataJson TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username);
CREATE INDEX IF NOT EXISTS idx_sessions_key ON sessions(key);

CREATE TABLE IF NOT EXISTS activity_logs (
  id TEXT PRIMARY KEY,
  type TEXT,
  username TEXT,
  productId TEXT,
  status TEXT,
  details TEXT,
  ip TEXT,
  userAgent TEXT,
  timestamp TEXT
);

CREATE INDEX IF NOT EXISTS idx_activity_time ON activity_logs(timestamp);

CREATE TABLE IF NOT EXISTS sellers (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  passwordHash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'Seller',
  status TEXT NOT NULL DEFAULT 'active',
  ownerId TEXT NOT NULL UNIQUE,
  createdAt TEXT NOT NULL,
  lastLoginAt TEXT
);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  keyHash TEXT NOT NULL UNIQUE,
  keyPrefix TEXT NOT NULL,
  username TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'Developer',
  ownerId TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  lastUsedAt TEXT,
  createdAt TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(keyHash);
CREATE INDEX IF NOT EXISTS idx_api_keys_owner ON api_keys(ownerId);
CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys(keyPrefix);

CREATE TABLE IF NOT EXISTS blacklists (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  reason TEXT,
  bannedBy TEXT,
  ownerId TEXT,
  createdAt TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_blacklists_owner ON blacklists(ownerId);

CREATE TABLE IF NOT EXISTS resellers (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  passwordHash TEXT NOT NULL,
  balanceCredits INTEGER DEFAULT 0,
  allowedProductIds TEXT DEFAULT '["*"]',
  maxKeysPerBatch INTEGER DEFAULT 50,
  notes TEXT,
  ownerId TEXT,
  createdAt TEXT NOT NULL,
  lastLoginAt TEXT
);

CREATE TABLE IF NOT EXISTS webhooks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  events TEXT NOT NULL DEFAULT '["*"]',
  isEnabled INTEGER NOT NULL DEFAULT 1,
  notes TEXT,
  ownerId TEXT,
  createdAt TEXT NOT NULL,
  updatedAt TEXT NOT NULL,
  lastTriggeredAt TEXT,
  lastStatus TEXT
);

CREATE TABLE IF NOT EXISTS platform_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updatedAt TEXT NOT NULL
);
