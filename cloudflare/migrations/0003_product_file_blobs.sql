-- Product file payloads (executables, dependencies, config). Stored in D1 to avoid Cloudflare free KV write caps.
CREATE TABLE IF NOT EXISTS product_file_blobs (
  productId TEXT NOT NULL,
  fileId TEXT NOT NULL,
  fileName TEXT NOT NULL,
  fileType TEXT NOT NULL DEFAULT 'Executable',
  version TEXT NOT NULL DEFAULT '1.0.0',
  sizeBytes INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  dataBase64 TEXT NOT NULL,
  uploadedAt TEXT NOT NULL,
  updatedAt TEXT NOT NULL,
  downloadCount INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (productId, fileId)
);

CREATE INDEX IF NOT EXISTS idx_product_file_blobs_product ON product_file_blobs(productId);
CREATE INDEX IF NOT EXISTS idx_product_file_blobs_name ON product_file_blobs(productId, fileName);
