#!/usr/bin/env node
/**
 * One-time setup for your own deployment:
 *   npm run setup -- --host auth.yourdomain.com --docs docs.yourdomain.com
 *
 * Generates your host key, pins its public half in the server, SDK and docs, fills in your
 * domains, creates cloudflare/wrangler.toml and .dev.vars, and packages the SDK download.
 */
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { crc32, deflateRawSync } from "node:zlib";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { values } = parseArgs({ options: { host: { type: "string" }, docs: { type: "string" } } });
const HOSTNAME = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/;

function fail(message) {
  console.error(message);
  process.exit(1);
}

if (!HOSTNAME.test(values.host ?? "") || !HOSTNAME.test(values.docs ?? "")) {
  fail("Usage: npm run setup -- --host auth.yourdomain.com --docs docs.yourdomain.com");
}
const devVars = join(ROOT, "cloudflare/.dev.vars");
const wranglerToml = join(ROOT, "cloudflare/wrangler.toml");
if (existsSync(devVars) || existsSync(wranglerToml)) {
  fail("Already set up: cloudflare/.dev.vars or cloudflare/wrangler.toml exists. Your host key was left unchanged.");
}

function walk(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    if (["node_modules", ".git", ".wrangler", "dist", "lib", "bin", "build_temp", "downloads"].includes(e.name)) return [];
    const path = join(dir, e.name);
    return e.isDirectory() ? walk(path) : [path];
  });
}

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const seed = Buffer.from(privateKey.export({ format: "jwk" }).d, "base64url");
const pub = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
const cBytes = [0, 8, 16, 24]
  .map((i) => [...pub.subarray(i, i + 8)].map((b) => `0x${b.toString(16).padStart(2, "0")}`).join(", "))
  .join(",\n    ");

const TEXT = /\.(ts|js|json|html|txt|md|toml|cpp|hpp|h|swift)$/;
for (const path of ["cloudflare", "docs-site", "mcp-server", "sdk"].flatMap((d) => walk(join(ROOT, d)))) {
  if (!TEXT.test(path) || path.endsWith("package-lock.json")) continue;
  const before = readFileSync(path, "utf8");
  const after = before
    .replaceAll("auth.example.com", values.host)
    .replaceAll("docs.example.com", values.docs)
    .replaceAll("0".repeat(64), pub.toString("hex"))
    .replace(/(?:0x00,?\s*){32}(?=\})/, `${cBytes}\n`);
  if (after !== before) writeFileSync(path, after);
}

writeFileSync(wranglerToml, readFileSync(join(ROOT, "cloudflare/wrangler.example.toml")));
writeFileSync(devVars, [
  `ONP_HOST_PRIVATE_KEY=${seed.toString("hex")}`,
  `ADMIN_PASSWORD=${randomBytes(18).toString("base64url")}`,
  `ADMIN_TOKEN=${randomBytes(32).toString("base64url")}`,
  "",
].join("\n"), { mode: 0o600 });

/** Minimal ZIP writer, so the SDK download always carries your pinned key. */
function zip(entries) {
  const parts = [];
  const central = [];
  let offset = 0;
  for (const [name, data] of entries) {
    const file = Buffer.from(name);
    const body = deflateRawSync(data);
    const meta = Buffer.alloc(26);
    meta.writeUInt16LE(20, 0);
    meta.writeUInt16LE(0x0800, 2);
    meta.writeUInt16LE(8, 4);
    meta.writeUInt16LE(0x21, 8);
    meta.writeUInt32LE(crc32(data), 10);
    meta.writeUInt32LE(body.length, 14);
    meta.writeUInt32LE(data.length, 18);
    meta.writeUInt16LE(file.length, 22);
    parts.push(Buffer.from("504b0304", "hex"), meta, file, body);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE(offset, 10);
    central.push(Buffer.from("504b01021400", "hex"), meta, tail, file);
    offset += 30 + file.length + body.length;
  }
  const dir = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(dir.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, dir, end]);
}

const sdk = join(ROOT, "sdk");
const archive = zip(walk(sdk).map((p) => [relative(sdk, p).replaceAll("\\", "/"), readFileSync(p)]));
for (const site of ["cloudflare", "docs-site"]) {
  const dir = join(ROOT, site, "public/downloads");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "OpelaAuth-CPP-SDK.zip"), archive);
}

console.log(`Set up for ${values.host} and ${values.docs}.

Secrets are in cloudflare/.dev.vars. Back up ONP_HOST_PRIVATE_KEY somewhere safe: every app
you ship pins its public half, so losing it means updating all of them.

Next: create the D1 database and KV namespaces, and put their IDs in cloudflare/wrangler.toml.
See "Deploy" in README.md.`);
