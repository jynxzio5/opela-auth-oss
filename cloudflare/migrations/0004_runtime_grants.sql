-- Short-lived encrypted runtime download grants (replaces KV runtime_grant:*).
CREATE TABLE IF NOT EXISTS runtime_grants (
  grantId TEXT PRIMARY KEY,
  productId TEXT NOT NULL,
  fileId TEXT NOT NULL,
  fileName TEXT NOT NULL,
  username TEXT NOT NULL,
  sessionToken TEXT NOT NULL,
  keyB64 TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  sizeBytes INTEGER NOT NULL DEFAULT 0,
  expiresAt TEXT NOT NULL,
  downloadCount INTEGER NOT NULL DEFAULT 0,
  maxDownloads INTEGER NOT NULL DEFAULT 3,
  createdAt TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runtime_grants_expiry ON runtime_grants(expiresAt);
