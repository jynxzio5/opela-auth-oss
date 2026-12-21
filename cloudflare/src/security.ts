/** Shared auth, hashing, tenancy, and HTTP hardening helpers. */

export type AuthContext = {
  isAuthed: boolean;
  username: string;
  role: string;
  ownerId?: string | null;
};

const PBKDF2_ITERS = 100_000;
const HASH_PREFIX = "pbkdf2";

const ALLOWED_CORS_ORIGINS = new Set([
  "https://auth.example.com",
  "https://docs.example.com",
  "http://localhost:8787",
  "http://127.0.0.1:8787",
  "http://localhost:5173",
  "http://127.0.0.1:5173",
]);

const WEBHOOK_HOST_ALLOWLIST = [
  "discord.com",
  "discordapp.com",
];

function bytesToHex(buf: ArrayBuffer | Uint8Array): string {
  const arr = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0) throw new Error("Invalid hex length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function sha256Hex(input: string): Promise<string> {
  const enc = new TextEncoder().encode(input);
  const buf = await crypto.subtle.digest("SHA-256", enc);
  return bytesToHex(buf);
}

async function pbkdf2Hex(password: string, saltHex: string, iterations = PBKDF2_ITERS): Promise<string> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: hexToBytes(saltHex),
      iterations,
    },
    keyMaterial,
    256,
  );
  return bytesToHex(bits);
}

/** New hashes use `pbkdf2$iters$salt$hash`. Legacy SHA-256 hex still verifies. */
export async function hashPassword(password: string): Promise<string> {
  const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
  const digest = await pbkdf2Hex(password, salt, PBKDF2_ITERS);
  return `${HASH_PREFIX}$${PBKDF2_ITERS}$${salt}$${digest}`;
}

export async function verifyPassword(password: string, stored: string): Promise<{ ok: boolean; needsRehash: boolean }> {
  const value = String(stored || "");
  if (!value) return { ok: false, needsRehash: false };

  if (value.startsWith(`${HASH_PREFIX}$`)) {
    const parts = value.split("$");
    if (parts.length !== 4) return { ok: false, needsRehash: false };
    const iterations = Number(parts[1]) || PBKDF2_ITERS;
    const salt = parts[2];
    const expected = parts[3];
    const actual = await pbkdf2Hex(password, salt, iterations);
    return { ok: timingSafeEqualHex(actual, expected), needsRehash: iterations !== PBKDF2_ITERS };
  }

  // Legacy unsalted SHA-256 — accept once, then rehash on successful login.
  const legacy = await sha256Hex(password);
  return { ok: timingSafeEqualHex(legacy, value), needsRehash: true };
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function isSuperAdmin(auth: AuthContext): boolean {
  return auth.isAuthed && auth.role === "Super Admin" && !auth.ownerId;
}

export function canAccessOwner(auth: AuthContext, ownerId?: string | null): boolean {
  if (!auth.isAuthed) return false;
  if (isSuperAdmin(auth)) return true;
  if (!auth.ownerId) return false;
  if (!ownerId) return false;
  return auth.ownerId === ownerId;
}

export function assertProductAccess(
  auth: AuthContext,
  product: { id?: string; slug?: string; ownerId?: string | null } | null | undefined,
): void {
  if (!product) throw new HttpError(404, "Product not found");
  if (isSuperAdmin(auth)) return;
  if (!auth.ownerId) throw new HttpError(403, "Tenant scope required");
  if (product.ownerId && product.ownerId !== auth.ownerId) {
    throw new HttpError(403, "Product access denied");
  }
  if (!product.ownerId) throw new HttpError(403, "Product access denied");
}

export class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function corsHeaders(request?: Request): Record<string, string> {
  const origin = request?.headers.get("Origin") || "";
  const allowOrigin = origin && ALLOWED_CORS_ORIGINS.has(origin) ? origin : "https://auth.example.com";
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Opela-Client, x-api-key",
    "Vary": "Origin",
  };
}

export function isAllowedWebhookUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    if (host === "localhost" || host.endsWith(".local") || host === "127.0.0.1" || host === "::1") {
      return false;
    }
    // Block obvious private/link-local ranges
    if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|169\.254\.)/.test(host)) return false;
    return WEBHOOK_HOST_ALLOWLIST.some((allowed) => host === allowed || host.endsWith(`.${allowed}`));
  } catch {
    return false;
  }
}

export async function enforceHttpRateLimit(
  kv: KVNamespace,
  key: string,
  limitPerMinute: number,
): Promise<{ limited: boolean; remaining: number }> {
  const limit = Math.max(1, Math.min(limitPerMinute || 120, 5000));
  const window = Math.floor(Date.now() / 60000);
  const rateKey = `rate:http:${key}:${window}`;
  try {
    const cur = Number((await kv.get(rateKey)) || "0");
    if (cur >= limit) return { limited: true, remaining: 0 };
    await kv.put(rateKey, String(cur + 1), { expirationTtl: 120 });
    return { limited: false, remaining: Math.max(0, limit - cur - 1) };
  } catch {
    return { limited: false, remaining: limit };
  }
}

export function fileExtensionAllowed(fileName: string, allowed: string[]): boolean {
  const lower = fileName.toLowerCase();
  const dot = lower.lastIndexOf(".");
  if (dot < 0) return false;
  const ext = lower.slice(dot);
  return allowed.map((e) => e.toLowerCase()).includes(ext);
}

export function safeClientError(err: unknown): { error: string; status: number } {
  if (err instanceof HttpError) return { error: err.message, status: err.status };
  const msg = err instanceof Error ? err.message : String(err ?? "");
  if (/quota|limit|too many requests|10048|429/i.test(msg)) {
    return {
      error: "Storage write quota exceeded. Product files now use D1 — redeploy if you still see this, or retry shortly.",
      status: 503,
    };
  }
  if (err instanceof Error && /not found|denied|required|invalid|forbidden|exceeds|not allowed|disabled/i.test(err.message)) {
    return { error: err.message, status: 400 };
  }
  if (err instanceof Error && msg.trim()) {
    // Surface real messages for admin/debug instead of opaque 500s.
    return { error: msg.length > 180 ? msg.slice(0, 180) + "…" : msg, status: 500 };
  }
  return { error: "Internal Server Error", status: 500 };
}
