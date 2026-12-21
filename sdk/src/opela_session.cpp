#include "opela_session.hpp"
#include "monocypher.h"
#include "monocypher-ed25519.h"
#include "sha256.h"
#include <windows.h>
#include <wincrypt.h>
#include <cstring>
#include <stdexcept>

#pragma comment(lib, "advapi32.lib")

namespace Opela::Protocol {

static void SecureRandom(uint8_t* out, size_t len) {
    HCRYPTPROV hProv = 0;
    BOOL ok = FALSE;
    if (CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        ok = CryptGenRandom(hProv, (DWORD)len, out);
        CryptReleaseContext(hProv, 0);
    }
    if (!ok) throw std::runtime_error("System random number generator is unavailable.");
}

// AntiReplayWindow
bool AntiReplayWindow::Check(uint64_t sequence) const {
    if (sequence == 0) return false;
    if (sequence > m_maxSequence) return true;
    uint64_t diff = m_maxSequence - sequence;
    if (diff >= 64) return false;
    return (m_bitmap & (1ULL << diff)) == 0;
}

void AntiReplayWindow::Commit(uint64_t sequence) {
    if (sequence == 0) return;
    if (sequence > m_maxSequence) {
        uint64_t diff = sequence - m_maxSequence;
        if (diff < 64) {
            m_bitmap = (m_bitmap << diff) | 1ULL;
        } else {
            m_bitmap = 1ULL;
        }
        m_maxSequence = sequence;
    } else {
        uint64_t diff = m_maxSequence - sequence;
        if (diff < 64) {
            m_bitmap |= (1ULL << diff);
        }
    }
}

// OpcodeTable
OpcodeTable::OpcodeTable(const uint8_t seed[32]) {
    std::memcpy(m_seed, seed, 32);
    static const uint16_t standardOpcodes[] = {
        0x0001, 0x0002, 0x0003, 0x0010, 0x0011, 0x0020, 0x0021,
        0x0030, 0x0031, 0x0050, 0x0051, 0x0070, 0x0072, 0x0080, 0x00FF
    };
    for (uint16_t op : standardOpcodes) {
        registerLogical(op);
    }
}

uint16_t OpcodeTable::derivePhysical(uint16_t logical) {
    uint8_t msg[2 + 21];
    msg[0] = (uint8_t)(logical & 0xFF);
    msg[1] = (uint8_t)((logical >> 8) & 0xFF);
    std::memcpy(msg + 2, "ONP-OPCODE-DERIVATION", 21);
    uint8_t h[32];
    onp_hmac_sha256(m_seed, 32, msg, sizeof(msg), h);
    uint16_t raw = (uint16_t)h[0] | ((uint16_t)h[1] << 8);
    return raw == 0 ? 1 : raw;
}

uint16_t OpcodeTable::registerLogical(uint16_t logical) {
    auto it = m_forward.find(logical);
    if (it != m_forward.end()) return it->second;

    uint16_t cand = derivePhysical(logical);
    while (m_reverse.find(cand) != m_reverse.end()) {
        cand = (uint16_t)((cand + 1) & 0xFFFF);
        if (cand == 0) cand = 1;
    }
    m_forward[logical] = cand;
    m_reverse[cand] = logical;
    return cand;
}

uint16_t OpcodeTable::toPhysical(uint16_t logical) {
    auto it = m_forward.find(logical);
    if (it != m_forward.end()) return it->second;
    return registerLogical(logical);
}

uint16_t OpcodeTable::toLogical(uint16_t physical) {
    auto it = m_reverse.find(physical);
    if (it != m_reverse.end()) return it->second;
    return Constants::LogicalOpcode::GenericJson;
}

// Session
Session::Session() {
    Reset();
}

Session::~Session() {
    Reset();
}

void Session::Reset() {
    std::memset(m_clientPrivKey, 0, sizeof(m_clientPrivKey));
    std::memset(m_clientPubKey, 0, sizeof(m_clientPubKey));
    std::memset(m_localNonce, 0, sizeof(m_localNonce));
    std::memset(m_clientWriteKey, 0, sizeof(m_clientWriteKey));
    std::memset(m_serverWriteKey, 0, sizeof(m_serverWriteKey));

    m_isEstablished = false;
    m_sendSequence = 0;
    m_opcodeTable.reset();
    m_replayWindow = AntiReplayWindow();

    // Generate new ephemeral keys
    SecureRandom(m_clientPrivKey, 32);
    SecureRandom(m_localNonce, 16);
    SecureRandom((uint8_t*)&m_epoch, sizeof(m_epoch));
    if (m_epoch == 0) m_epoch = 1;

    crypto_x25519_public_key(m_clientPubKey, m_clientPrivKey);
}

std::vector<uint8_t> Session::CreateHandshakeSyn() {
    std::vector<uint8_t> synFrame(Constants::EnvelopeHeaderSize + Constants::PublicKeySize + Constants::HandshakeNonceSize);
    synFrame[0] = Constants::Magic0;
    synFrame[1] = Constants::Magic1;
    synFrame[2] = Constants::ProtocolVersion;
    synFrame[3] = Constants::Flags::HandshakeSyn;
    uint32_t payloadLen = (uint32_t)(Constants::PublicKeySize + Constants::HandshakeNonceSize);
    std::memcpy(synFrame.data() + 4, &payloadLen, 4);

    std::memcpy(synFrame.data() + Constants::EnvelopeHeaderSize, m_clientPubKey, Constants::PublicKeySize);
    std::memcpy(synFrame.data() + Constants::EnvelopeHeaderSize + Constants::PublicKeySize, m_localNonce, Constants::HandshakeNonceSize);
    return synFrame;
}

bool Session::ProcessHandshakeAck(const uint8_t* ackFrame, size_t ackLen, std::string& errorMsg) {
    const size_t expectedLen = Constants::EnvelopeHeaderSize + Constants::PublicKeySize + Constants::HandshakeNonceSize + Constants::SignatureSize;
    if (ackLen < expectedLen) {
        errorMsg = "HANDSHAKE_ACK frame too short.";
        return false;
    }

    if (ackFrame[0] != Constants::Magic0 || ackFrame[1] != Constants::Magic1) {
        errorMsg = "Invalid protocol magic in HANDSHAKE_ACK.";
        return false;
    }

    if ((ackFrame[3] & Constants::Flags::HandshakeAck) == 0) {
        errorMsg = "Expected HANDSHAKE_ACK flag in response.";
        return false;
    }

    const uint8_t* serverPubKey = ackFrame + Constants::EnvelopeHeaderSize;
    const uint8_t* serverNonce = serverPubKey + Constants::PublicKeySize;
    const uint8_t* serverSig = serverNonce + Constants::HandshakeNonceSize;

    // Verify Server Ed25519 signature
    // Transcript: clientPubKey (32) || clientNonce (16) || serverPubKey (32) || serverNonce (16)
    uint8_t transcript[96];
    std::memcpy(transcript, m_clientPubKey, 32);
    std::memcpy(transcript + 32, m_localNonce, 16);
    std::memcpy(transcript + 48, serverPubKey, 32);
    std::memcpy(transcript + 80, serverNonce, 16);

    int check = crypto_ed25519_check(serverSig, Constants::HostPublicKey, transcript, sizeof(transcript));
    if (check != 0) {
        errorMsg = "ONP Security Violation: Server Ed25519 host key signature verification failed. Potential MITM attack!";
        return false;
    }

    // Ephemeral X25519 Agreement
    uint8_t sharedSecret[32];
    crypto_x25519(sharedSecret, m_clientPrivKey, serverPubKey);

    // HKDF-SHA256 Derivation: Salt = ClientNonce || ServerNonce
    uint8_t salt[32];
    std::memcpy(salt, m_localNonce, 16);
    std::memcpy(salt + 16, serverNonce, 16);

    uint8_t okm[96];
    const char* info = "ONP-v1-SESSION-KEYS";
    onp_hkdf_sha256(sharedSecret, 32, salt, 32, (const uint8_t*)info, std::strlen(info), okm, sizeof(okm));

    // Client side:
    // client_write_key = okm[0..32]
    // server_write_key = okm[32..64]
    // opcode_seed      = okm[64..96]
    std::memcpy(m_clientWriteKey, okm, 32);
    std::memcpy(m_serverWriteKey, okm + 32, 32);
    uint8_t opcodeSeed[32];
    std::memcpy(opcodeSeed, okm + 64, 32);

    // Clean sensitive scratch buffers
    std::memset(sharedSecret, 0, sizeof(sharedSecret));
    std::memset(salt, 0, sizeof(salt));
    std::memset(okm, 0, sizeof(okm));

    m_opcodeTable = std::make_unique<OpcodeTable>(opcodeSeed);

    m_isEstablished = true;
    return true;
}

std::vector<uint8_t> Session::Encrypt(uint16_t logicalOpcode, const uint8_t* payload, size_t payloadLen) {
    if (!m_isEstablished || !m_opcodeTable) {
        throw std::runtime_error("ONP session is not established.");
    }

    uint16_t physicalOpcode = m_opcodeTable->toPhysical(logicalOpcode);
    size_t plainLen = 2 + payloadLen;
    std::vector<uint8_t> plaintext(plainLen);
    plaintext[0] = (uint8_t)(physicalOpcode & 0xFF);
    plaintext[1] = (uint8_t)((physicalOpcode >> 8) & 0xFF);
    if (payloadLen > 0) {
        std::memcpy(plaintext.data() + 2, payload, payloadLen);
    }

    m_sendSequence++;
    uint8_t nonce[Constants::NonceSize];
    std::memcpy(nonce, &m_epoch, 4);
    std::memcpy(nonce + 4, &m_sendSequence, 8);

    uint32_t totalEncryptedLen = (uint32_t)(Constants::NonceSize + plainLen + Constants::MacTagSize);
    uint8_t encHeader[Constants::EnvelopeHeaderSize];
    encHeader[0] = Constants::Magic0;
    encHeader[1] = Constants::Magic1;
    encHeader[2] = Constants::ProtocolVersion;
    encHeader[3] = Constants::Flags::Encrypted;
    std::memcpy(encHeader + 4, &totalEncryptedLen, 4);

    std::vector<uint8_t> ciphertext(plainLen);
    uint8_t macTag[Constants::MacTagSize] = {0};

    crypto_aead_ctx aeadCtx;
    crypto_aead_init_ietf(&aeadCtx, m_clientWriteKey, nonce);
    crypto_aead_write(&aeadCtx, ciphertext.data(), macTag, encHeader, Constants::EnvelopeHeaderSize, plaintext.data(), plainLen);
    crypto_wipe(&aeadCtx, sizeof(aeadCtx));

    std::vector<uint8_t> frame(Constants::EnvelopeHeaderSize + totalEncryptedLen);
    std::memcpy(frame.data(), encHeader, Constants::EnvelopeHeaderSize);
    std::memcpy(frame.data() + Constants::EnvelopeHeaderSize, nonce, Constants::NonceSize);
    std::memcpy(frame.data() + Constants::EnvelopeHeaderSize + Constants::NonceSize, ciphertext.data(), plainLen);
    std::memcpy(frame.data() + Constants::EnvelopeHeaderSize + Constants::NonceSize + plainLen, macTag, Constants::MacTagSize);

    return frame;
}

bool Session::Decrypt(const uint8_t* frame, size_t frameLen, uint16_t& outOpcode, std::vector<uint8_t>& outPayload, std::string& errorMsg) {
    if (!m_isEstablished || !m_opcodeTable) {
        errorMsg = "ONP session is not established.";
        return false;
    }

    const size_t minLen = Constants::EnvelopeHeaderSize + Constants::NonceSize + Constants::MacTagSize + 2;
    if (frameLen < minLen) {
        errorMsg = "Frame too short for ONP encrypted payload.";
        return false;
    }

    if (frame[0] != Constants::Magic0 || frame[1] != Constants::Magic1) {
        errorMsg = "Invalid ONP protocol magic.";
        return false;
    }

    if ((frame[3] & Constants::Flags::Encrypted) == 0) {
        errorMsg = "Expected ENCRYPTED flag in frame.";
        return false;
    }

    uint32_t payloadLen = 0;
    std::memcpy(&payloadLen, frame + 4, 4);
    if (frameLen != Constants::EnvelopeHeaderSize + payloadLen) {
        errorMsg = "Malformed frame size mismatch.";
        return false;
    }

    const uint8_t* header = frame;
    uint8_t nonce[Constants::NonceSize];
    std::memcpy(nonce, frame + Constants::EnvelopeHeaderSize, Constants::NonceSize);

    uint64_t sequence = 0;
    std::memcpy(&sequence, nonce + 4, 8);

    if (!m_replayWindow.Check(sequence)) {
        errorMsg = "Replay attack detected: sequence rejected by sliding window.";
        return false;
    }

    size_t cipherLen = payloadLen - Constants::NonceSize - Constants::MacTagSize;
    const uint8_t* ciphertext = frame + Constants::EnvelopeHeaderSize + Constants::NonceSize;
    const uint8_t* tag = ciphertext + cipherLen;

    std::vector<uint8_t> plaintext(cipherLen);

    crypto_aead_ctx aeadCtx;
    crypto_aead_init_ietf(&aeadCtx, m_serverWriteKey, nonce);
    int res = crypto_aead_read(&aeadCtx, plaintext.data(), tag, header, Constants::EnvelopeHeaderSize, ciphertext, cipherLen);
    crypto_wipe(&aeadCtx, sizeof(aeadCtx));

    if (res != 0) {
        errorMsg = "ChaCha20-Poly1305 MAC tag verification failed.";
        return false;
    }

    m_replayWindow.Commit(sequence);

    uint16_t physicalOpcode = (uint16_t)plaintext[0] | ((uint16_t)plaintext[1] << 8);
    outOpcode = m_opcodeTable->toLogical(physicalOpcode);

    if (cipherLen > 2) {
        outPayload.assign(plaintext.begin() + 2, plaintext.end());
    } else {
        outPayload.clear();
    }

    return true;
}

} // namespace Opela::Protocol
