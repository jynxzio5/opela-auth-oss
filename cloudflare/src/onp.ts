import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';

export const PROTOCOL_MAGIC = new Uint8Array([0x4F, 0x4E]); // "ON"
export const PROTOCOL_VERSION = 1;
export const ENVELOPE_HEADER_SIZE = 8;
export const NONCE_SIZE = 12;
export const MAC_TAG_SIZE = 16;
export const PUBLIC_KEY_SIZE = 32;
export const HANDSHAKE_NONCE_SIZE = 16;
export const SIGNATURE_SIZE = 64;
export const MAX_FRAME_PAYLOAD_SIZE = 16 * 1024 * 1024; // 16 MiB

/** Pinned host public key — must match ONP_HOST_PRIVATE_KEY secret. */
export const ONP_HOST_PUBLIC_KEY_HEX =
  '0000000000000000000000000000000000000000000000000000000000000000';

export const Flags = {
  HANDSHAKE_SYN: 0x01,
  HANDSHAKE_ACK: 0x02,
  COMPRESSED:    0x04,
  ENCRYPTED:     0x08,
  HEARTBEAT:     0x10,
  ERROR:         0x20,
  TERMINATE:     0x80,
} as const;

export const LogicalOpcode = {
  SYS_PING:       0x0001,
  SYS_PONG:       0x0002,
  SYS_DISCONNECT: 0x0003,
  AUTH_TOKEN:     0x0010,
  AUTH_RESULT:    0x0011,
  LOBBY_JOIN:     0x0020,
  LOBBY_STATE:    0x0021,
  CLOUD_SAVE_PUT: 0x0030,
  CLOUD_SAVE_GET: 0x0031,
  RPC_CALL:       0x0050,
  RPC_REPLY:      0x0051,
  GET_PRODUCTS:   0x0070,
  GET_MANIFEST:   0x0072,
  ONP_TUNNEL:     0x0080,
  GENERIC_JSON:   0x00FF,
} as const;

const STANDARD_OPCODES: number[] = [
  LogicalOpcode.SYS_PING,
  LogicalOpcode.SYS_PONG,
  LogicalOpcode.SYS_DISCONNECT,
  LogicalOpcode.AUTH_TOKEN,
  LogicalOpcode.AUTH_RESULT,
  LogicalOpcode.LOBBY_JOIN,
  LogicalOpcode.LOBBY_STATE,
  LogicalOpcode.CLOUD_SAVE_PUT,
  LogicalOpcode.CLOUD_SAVE_GET,
  LogicalOpcode.RPC_CALL,
  LogicalOpcode.RPC_REPLY,
  LogicalOpcode.GET_PRODUCTS,
  LogicalOpcode.GET_MANIFEST,
  LogicalOpcode.ONP_TUNNEL,
  LogicalOpcode.GENERIC_JSON,
];

export function hexToBytes(hex: string): Uint8Array {
  const cleanHex = hex.trim().replace(/^0x/i, '');
  if (cleanHex.length % 2 !== 0) {
    throw new Error('Invalid hex string length');
  }
  const bytes = new Uint8Array(cleanHex.length / 2);
  for (let i = 0; i < cleanHex.length; i += 2) {
    bytes[i / 2] = parseInt(cleanHex.substring(i, i + 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export class AntiReplayWindow {
  private maxSequence = 0n;
  private bitmap = 0n;

  public check(sequence: bigint): boolean {
    if (sequence <= 0n) return false;

    if (sequence > this.maxSequence) {
      return true;
    } else {
      const diff = this.maxSequence - sequence;
      if (diff >= 64n) return false;
      const bit = 1n << diff;
      return (this.bitmap & bit) === 0n;
    }
  }

  public commit(sequence: bigint): void {
    if (sequence > this.maxSequence) {
      const diff = sequence - this.maxSequence;
      if (diff < 64n) {
        this.bitmap = (this.bitmap << diff) | 1n;
      } else {
        this.bitmap = 1n;
      }
      this.maxSequence = sequence;
    } else {
      const diff = this.maxSequence - sequence;
      if (diff < 64n) {
        this.bitmap |= 1n << diff;
      }
    }
  }

  public checkAndUpdate(sequence: bigint): boolean {
    if (!this.check(sequence)) return false;
    this.commit(sequence);
    return true;
  }
}

export class OpcodeTable {
  private seed: Uint8Array;
  private forwardMap = new Map<number, number>();
  private reverseMap = new Map<number, number>();

  constructor(seed: Uint8Array) {
    this.seed = new Uint8Array(seed);
    for (const logical of STANDARD_OPCODES) {
      this.registerLogical(logical);
    }
  }

  private derivePhysical(logical: number): number {
    const buf = new Uint8Array(2);
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    view.setUint16(0, logical, true);

    const mac = hmac.create(sha256, this.seed);
    mac.update(buf);
    mac.update(new TextEncoder().encode('ONP-OPCODE-DERIVATION'));
    const digest = mac.digest();

    const digestView = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
    const raw = digestView.getUint16(0, true);
    return raw === 0 ? 1 : raw;
  }

  public registerLogical(logical: number): number {
    const existing = this.forwardMap.get(logical);
    if (existing !== undefined) return existing;

    let candidate = this.derivePhysical(logical);
    while (this.reverseMap.has(candidate)) {
      candidate = (candidate + 1) & 0xffff;
      if (candidate === 0) candidate = 1;
    }

    this.forwardMap.set(logical, candidate);
    this.reverseMap.set(candidate, logical);
    return candidate;
  }

  public toPhysical(logical: number): number {
    const physical = this.forwardMap.get(logical);
    if (physical !== undefined) return physical;
    return this.registerLogical(logical);
  }

  public toLogical(physical: number): number {
    const logical = this.reverseMap.get(physical);
    if (logical === undefined) {
      return LogicalOpcode.GENERIC_JSON;
    }
    return logical;
  }

  public destroy(): void {
    this.seed.fill(0);
    this.forwardMap.clear();
    this.reverseMap.clear();
  }
}

export class OnpServerSession {
  public isEstablished = false;
  private privateKey: Uint8Array;
  public publicKey: Uint8Array;
  private localNonce: Uint8Array;
  private peerNonce: Uint8Array | null = null;

  private sendKey: Uint8Array | null = null; // server_write_key
  private recvKey: Uint8Array | null = null; // client_write_key
  private sendSequence = 0n;
  private replayWindow = new AntiReplayWindow();
  private opcodeTable: OpcodeTable | null = null;
  private epoch: number;
  private hostPrivateKey: Uint8Array;

  constructor(hostPrivateKeyHex?: string) {
    this.privateKey = crypto.getRandomValues(new Uint8Array(32));
    this.publicKey = x25519.getPublicKey(this.privateKey);
    this.localNonce = crypto.getRandomValues(new Uint8Array(HANDSHAKE_NONCE_SIZE));

    const epochBuf = crypto.getRandomValues(new Uint8Array(4));
    this.epoch = new DataView(epochBuf.buffer, epochBuf.byteOffset, epochBuf.byteLength).getUint32(0, true);

    const rawHex = hostPrivateKeyHex?.trim();
    if (!rawHex) {
      throw new Error('ONP_HOST_PRIVATE_KEY is required (set via wrangler secret)');
    }
    this.hostPrivateKey = hexToBytes(rawHex);
  }

  public static isMatch(buf: Uint8Array): boolean {
    return (
      buf &&
      buf.length >= ENVELOPE_HEADER_SIZE &&
      buf[0] === PROTOCOL_MAGIC[0] &&
      buf[1] === PROTOCOL_MAGIC[1]
    );
  }

  public processHandshakeSyn(synFrame: Uint8Array): Uint8Array {
    if (synFrame.length < ENVELOPE_HEADER_SIZE + PUBLIC_KEY_SIZE + HANDSHAKE_NONCE_SIZE) {
      throw new Error('HANDSHAKE_SYN frame too short');
    }

    const flags = synFrame[3];
    if ((flags & Flags.HANDSHAKE_SYN) === 0) {
      throw new Error('Missing HANDSHAKE_SYN flag');
    }

    const clientPublicKey = synFrame.subarray(ENVELOPE_HEADER_SIZE, ENVELOPE_HEADER_SIZE + PUBLIC_KEY_SIZE);
    this.peerNonce = synFrame.subarray(
      ENVELOPE_HEADER_SIZE + PUBLIC_KEY_SIZE,
      ENVELOPE_HEADER_SIZE + PUBLIC_KEY_SIZE + HANDSHAKE_NONCE_SIZE
    );

    // Compute Diffie-Hellman Shared Secret (X25519)
    const sharedSecret = x25519.getSharedSecret(this.privateKey, clientPublicKey);

    // Salt = PeerNonce (client) || LocalNonce (server)
    const salt = new Uint8Array(HANDSHAKE_NONCE_SIZE * 2);
    salt.set(this.peerNonce, 0);
    salt.set(this.localNonce, HANDSHAKE_NONCE_SIZE);

    const okm = hkdf(
      sha256,
      sharedSecret,
      salt,
      new TextEncoder().encode('ONP-v1-SESSION-KEYS'),
      96
    );

    sharedSecret.fill(0);
    salt.fill(0);

    this.recvKey = new Uint8Array(okm.subarray(0, 32));  // client_write_key
    this.sendKey = new Uint8Array(okm.subarray(32, 64)); // server_write_key
    const opcodeSeed = new Uint8Array(okm.subarray(64, 96));
    okm.fill(0);

    this.opcodeTable = new OpcodeTable(opcodeSeed);
    this.isEstablished = true;

    // Transcript: [clientPublicKey (32B) || clientNonce (16B) || serverPublicKey (32B) || serverNonce (16B)] (96B)
    const transcript = new Uint8Array(96);
    transcript.set(clientPublicKey, 0);
    transcript.set(this.peerNonce, PUBLIC_KEY_SIZE);
    transcript.set(this.publicKey, PUBLIC_KEY_SIZE + HANDSHAKE_NONCE_SIZE);
    transcript.set(this.localNonce, PUBLIC_KEY_SIZE * 2 + HANDSHAKE_NONCE_SIZE);

    const signature = ed25519.sign(transcript, this.hostPrivateKey);

    // HANDSHAKE_ACK payload = [serverPublicKey (32B) || serverNonce (16B) || signature (64B)] (112B)
    const ackPayload = new Uint8Array(PUBLIC_KEY_SIZE + HANDSHAKE_NONCE_SIZE + SIGNATURE_SIZE);
    ackPayload.set(this.publicKey, 0);
    ackPayload.set(this.localNonce, PUBLIC_KEY_SIZE);
    ackPayload.set(signature, PUBLIC_KEY_SIZE + HANDSHAKE_NONCE_SIZE);

    const ackFrame = new Uint8Array(ENVELOPE_HEADER_SIZE + ackPayload.length);
    ackFrame[0] = PROTOCOL_MAGIC[0];
    ackFrame[1] = PROTOCOL_MAGIC[1];
    ackFrame[2] = PROTOCOL_VERSION;
    ackFrame[3] = Flags.HANDSHAKE_ACK;

    const view = new DataView(ackFrame.buffer, ackFrame.byteOffset, ackFrame.byteLength);
    view.setUint32(4, ackPayload.length, true);

    ackFrame.set(ackPayload, ENVELOPE_HEADER_SIZE);
    return ackFrame;
  }

  public encrypt(logicalOpcode: number, payload: Uint8Array): Uint8Array {
    if (!this.isEstablished || !this.sendKey || !this.opcodeTable) {
      throw new Error('ONP Session not established');
    }

    const physicalOpcode = this.opcodeTable.toPhysical(logicalOpcode);
    const plaintext = new Uint8Array(2 + payload.length);
    const pView = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
    pView.setUint16(0, physicalOpcode, true);
    plaintext.set(payload, 2);

    if (this.sendSequence >= 0xffffffffffffffffn) {
      throw new Error('ONP sequence exhausted: session must re-key');
    }
    this.sendSequence += 1n;

    const nonce = new Uint8Array(NONCE_SIZE);
    const nView = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
    nView.setUint32(0, this.epoch, true);
    nView.setBigUint64(4, this.sendSequence, true);

    const totalEncryptedLen = NONCE_SIZE + plaintext.length + MAC_TAG_SIZE;
    const header = new Uint8Array(ENVELOPE_HEADER_SIZE);
    header[0] = PROTOCOL_MAGIC[0];
    header[1] = PROTOCOL_MAGIC[1];
    header[2] = PROTOCOL_VERSION;
    header[3] = Flags.ENCRYPTED;
    const hView = new DataView(header.buffer, header.byteOffset, header.byteLength);
    hView.setUint32(4, totalEncryptedLen, true);

    const cipher = chacha20poly1305(this.sendKey, nonce, header);
    const ciphertextAndTag = cipher.encrypt(plaintext);

    const frame = new Uint8Array(ENVELOPE_HEADER_SIZE + NONCE_SIZE + ciphertextAndTag.length);
    frame.set(header, 0);
    frame.set(nonce, ENVELOPE_HEADER_SIZE);
    frame.set(ciphertextAndTag, ENVELOPE_HEADER_SIZE + NONCE_SIZE);

    return frame;
  }

  public decrypt(frame: Uint8Array): { opcode: number; data: Uint8Array } {
    if (!this.isEstablished || !this.recvKey || !this.opcodeTable) {
      throw new Error('ONP Session not established');
    }

    if (frame.length < ENVELOPE_HEADER_SIZE + NONCE_SIZE + MAC_TAG_SIZE + 2) {
      throw new Error('Frame too short for ONP payload');
    }

    if (frame[0] !== PROTOCOL_MAGIC[0] || frame[1] !== PROTOCOL_MAGIC[1]) {
      throw new Error('Invalid ONP protocol magic');
    }

    if (frame[2] !== PROTOCOL_VERSION) {
      throw new Error(`Unsupported ONP protocol version: ${frame[2]}`);
    }

    if ((frame[3] & Flags.ENCRYPTED) === 0) {
      throw new Error('Invalid ONP flags: expected ENCRYPTED');
    }

    const fView = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    const payloadLen = fView.getUint32(4, true);

    if (payloadLen > MAX_FRAME_PAYLOAD_SIZE) {
      throw new Error(`ONP frame exceeds maximum allowed size (${payloadLen} > ${MAX_FRAME_PAYLOAD_SIZE})`);
    }

    const expectedTotal = ENVELOPE_HEADER_SIZE + payloadLen;
    if (frame.length !== expectedTotal) {
      throw new Error(`Incomplete or malformed ONP frame: expected ${expectedTotal}B, got ${frame.length}B`);
    }

    const encryptedBlock = frame.subarray(ENVELOPE_HEADER_SIZE, expectedTotal);
    const nonce = encryptedBlock.subarray(0, NONCE_SIZE);
    const nView = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
    const sequence = nView.getBigUint64(4, true);

    // 1. Non-mutating pre-auth replay check
    if (!this.replayWindow.check(sequence)) {
      throw new Error(`Replay attack detected: sequence ${sequence} rejected by sliding window`);
    }

    const header = frame.subarray(0, ENVELOPE_HEADER_SIZE);
    const ciphertextAndTag = encryptedBlock.subarray(NONCE_SIZE);

    // 2. Authenticated decryption
    const decipher = chacha20poly1305(this.recvKey, nonce, header);
    const plaintext = decipher.decrypt(ciphertextAndTag);

    // 3. Commit sequence after AEAD verification succeeds
    this.replayWindow.commit(sequence);

    if (plaintext.length < 2) {
      throw new Error('Plaintext too short to contain physical opcode');
    }

    const pView = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
    const physicalOpcode = pView.getUint16(0, true);
    const logicalOpcode = this.opcodeTable.toLogical(physicalOpcode);
    const data = plaintext.subarray(2);

    return { opcode: logicalOpcode, data };
  }

  public destroy(): void {
    if (this.sendKey) {
      this.sendKey.fill(0);
      this.sendKey = null;
    }
    if (this.recvKey) {
      this.recvKey.fill(0);
      this.recvKey = null;
    }
    this.localNonce.fill(0);
    if (this.peerNonce) this.peerNonce.fill(0);
    if (this.opcodeTable) {
      this.opcodeTable.destroy();
      this.opcodeTable = null;
    }
    this.isEstablished = false;
  }
}
