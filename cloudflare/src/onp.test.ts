import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ENVELOPE_HEADER_SIZE,
  Flags,
  HANDSHAKE_NONCE_SIZE,
  OnpServerSession,
  PROTOCOL_MAGIC,
  PUBLIC_KEY_SIZE,
  ONP_HOST_PUBLIC_KEY_HEX,
} from "./onp.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";

const TEST_HOST_PRIVATE = Buffer.from(ed25519.utils.randomSecretKey()).toString("hex");

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

test("OnpServerSession requires private key", () => {
  assert.throws(() => new OnpServerSession(undefined), /ONP_HOST_PRIVATE_KEY/);
  assert.throws(() => new OnpServerSession("  "), /ONP_HOST_PRIVATE_KEY/);
});

test("ONP handshake SYN/ACK establishes session", () => {
  const server = new OnpServerSession(TEST_HOST_PRIVATE);
  const clientPriv = crypto.getRandomValues(new Uint8Array(32));
  const clientPub = x25519.getPublicKey(clientPriv);
  const clientNonce = crypto.getRandomValues(new Uint8Array(HANDSHAKE_NONCE_SIZE));

  const syn = new Uint8Array(ENVELOPE_HEADER_SIZE + PUBLIC_KEY_SIZE + HANDSHAKE_NONCE_SIZE);
  syn[0] = PROTOCOL_MAGIC[0];
  syn[1] = PROTOCOL_MAGIC[1];
  syn[2] = 1; // version
  syn[3] = Flags.HANDSHAKE_SYN;
  syn.set(clientPub, ENVELOPE_HEADER_SIZE);
  syn.set(clientNonce, ENVELOPE_HEADER_SIZE + PUBLIC_KEY_SIZE);

  assert.equal(OnpServerSession.isMatch(syn), true);
  const ack = server.processHandshakeSyn(syn);
  assert.ok(ack.length > ENVELOPE_HEADER_SIZE);
  assert.equal(ack[3] & Flags.HANDSHAKE_ACK, Flags.HANDSHAKE_ACK);
  assert.equal(server.isEstablished, true);
});

test("published docs pin the server's host key", () => {
  for (const file of ["spec.json", "llms.txt", "index.html"]) {
    const text = readFileSync(new URL(`../../docs-site/public/${file}`, import.meta.url), "utf8");
    assert.ok(text.includes(ONP_HOST_PUBLIC_KEY_HEX), file);
  }
});
