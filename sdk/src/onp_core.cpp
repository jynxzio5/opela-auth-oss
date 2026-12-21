#include "../include/onp/onp.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"
#include "sha256.h"

#include <stdlib.h>
#include <string.h>
#include <map>
#include <vector>
#include <string>

#if defined(_WIN32) || defined(_WIN64)
#  include <windows.h>
#  include <wincrypt.h>
#else
#  include <fcntl.h>
#  include <unistd.h>
#endif

/* Pinned Ed25519 Host Public Key */
static const uint8_t HOST_PUBLIC_KEY[32] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* OS Cryptographic Random Bytes */
static bool secure_random(uint8_t* out, size_t len) {
#if defined(_WIN32) || defined(_WIN64)
    HCRYPTPROV hProv = 0;
    if (!CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) return false;
    const BOOL ok = CryptGenRandom(hProv, (DWORD)len, out);
    CryptReleaseContext(hProv, 0);
    return ok != FALSE;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return false;
    size_t done = 0;
    while (done < len) {
        const ssize_t n = read(fd, out + done, len - done);
        if (n <= 0) break;
        done += (size_t)n;
    }
    close(fd);
    return done == len;
#endif
}

/* RFC 8439 IETF ChaCha20-Poly1305 AEAD */
static void ietf_aead_lock(
    uint8_t* cipher_text,
    uint8_t mac[16],
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t* ad,
    size_t ad_size,
    const uint8_t* plain_text,
    size_t text_size
) {
    uint8_t auth_key[64];
    memset(auth_key, 0, sizeof(auth_key));
    crypto_chacha20_ietf(auth_key, auth_key, 64, key, nonce, 0);
    crypto_chacha20_ietf(cipher_text, plain_text, text_size, key, nonce, 1);

    uint8_t zero[16] = {0};
    uint8_t sizes[16];
    for (int i = 0; i < 8; ++i) {
        sizes[i]     = (uint8_t)((ad_size >> (i * 8)) & 0xFF);
        sizes[8 + i] = (uint8_t)((text_size >> (i * 8)) & 0xFF);
    }

    crypto_poly1305_ctx poly_ctx;
    crypto_poly1305_init(&poly_ctx, auth_key);
    if (ad && ad_size > 0) {
        crypto_poly1305_update(&poly_ctx, ad, ad_size);
        size_t pad = (16 - (ad_size % 16)) % 16;
        if (pad > 0) crypto_poly1305_update(&poly_ctx, zero, pad);
    }
    if (cipher_text && text_size > 0) {
        crypto_poly1305_update(&poly_ctx, cipher_text, text_size);
        size_t pad = (16 - (text_size % 16)) % 16;
        if (pad > 0) crypto_poly1305_update(&poly_ctx, zero, pad);
    }
    crypto_poly1305_update(&poly_ctx, sizes, 16);
    crypto_poly1305_final(&poly_ctx, mac);

    crypto_wipe(auth_key, sizeof(auth_key));
}

static int ietf_aead_unlock(
    uint8_t* plain_text,
    const uint8_t mac[16],
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t* ad,
    size_t ad_size,
    const uint8_t* cipher_text,
    size_t text_size
) {
    uint8_t auth_key[64];
    uint8_t real_mac[16];
    memset(auth_key, 0, sizeof(auth_key));
    crypto_chacha20_ietf(auth_key, auth_key, 64, key, nonce, 0);

    uint8_t zero[16] = {0};
    uint8_t sizes[16];
    for (int i = 0; i < 8; ++i) {
        sizes[i]     = (uint8_t)((ad_size >> (i * 8)) & 0xFF);
        sizes[8 + i] = (uint8_t)((text_size >> (i * 8)) & 0xFF);
    }

    crypto_poly1305_ctx poly_ctx;
    crypto_poly1305_init(&poly_ctx, auth_key);
    if (ad && ad_size > 0) {
        crypto_poly1305_update(&poly_ctx, ad, ad_size);
        size_t pad = (16 - (ad_size % 16)) % 16;
        if (pad > 0) crypto_poly1305_update(&poly_ctx, zero, pad);
    }
    if (cipher_text && text_size > 0) {
        crypto_poly1305_update(&poly_ctx, cipher_text, text_size);
        size_t pad = (16 - (text_size % 16)) % 16;
        if (pad > 0) crypto_poly1305_update(&poly_ctx, zero, pad);
    }
    crypto_poly1305_update(&poly_ctx, sizes, 16);
    crypto_poly1305_final(&poly_ctx, real_mac);

    int mismatch = crypto_verify16(mac, real_mac);
    if (!mismatch) {
        crypto_chacha20_ietf(plain_text, cipher_text, text_size, key, nonce, 1);
    }

    crypto_wipe(auth_key, sizeof(auth_key));
    crypto_wipe(real_mac, sizeof(real_mac));
    return mismatch;
}

/* 64-Frame Anti-Replay Sliding Window */
class AntiReplay {
public:
    uint64_t max_seq = 0;
    uint64_t bitmap = 0;

    void reset() {
        max_seq = 0;
        bitmap = 0;
    }

    bool check(uint64_t seq) const {
        if (seq == 0) return false;
        if (seq > max_seq) return true;
        uint64_t diff = max_seq - seq;
        if (diff >= 64) return false;
        return (bitmap & (1ULL << diff)) == 0;
    }

    void commit(uint64_t seq) {
        if (seq == 0) return;
        if (seq > max_seq) {
            uint64_t diff = seq - max_seq;
            if (diff < 64) {
                bitmap = (bitmap << diff) | 1ULL;
            } else {
                bitmap = 1ULL;
            }
            max_seq = seq;
        } else {
            uint64_t diff = max_seq - seq;
            if (diff < 64) {
                bitmap |= (1ULL << diff);
            }
        }
    }
};

/* Dynamic Rolling Opcode Translation Table */
class OpcodeEngine {
public:
    uint8_t seed[32];
    std::map<uint16_t, uint16_t> forward;
    std::map<uint16_t, uint16_t> reverse;

    explicit OpcodeEngine(const uint8_t s[32]) {
        memcpy(seed, s, 32);
        static const uint16_t standard_ops[] = {
            0x0001, 0x0002, 0x0003, 0x0010, 0x0011, 0x0020, 0x0021,
            0x0030, 0x0031, 0x0050, 0x0051, 0x0070, 0x0072, 0x0080, 0x00FF
        };
        for (uint16_t op : standard_ops) {
            register_logical(op);
        }
    }

    uint16_t derive_physical(uint16_t logical) {
        uint8_t msg[2 + 21];
        msg[0] = (uint8_t)(logical & 0xFF);
        msg[1] = (uint8_t)((logical >> 8) & 0xFF);
        memcpy(msg + 2, "ONP-OPCODE-DERIVATION", 21);
        uint8_t h[32];
        onp_hmac_sha256(seed, 32, msg, sizeof(msg), h);
        uint16_t raw = (uint16_t)h[0] | ((uint16_t)h[1] << 8);
        return raw == 0 ? 1 : raw;
    }

    uint16_t register_logical(uint16_t logical) {
        auto it = forward.find(logical);
        if (it != forward.end()) return it->second;

        uint16_t cand = derive_physical(logical);
        while (reverse.find(cand) != reverse.end()) {
            cand = (uint16_t)((cand + 1) & 0xFFFF);
            if (cand == 0) cand = 1;
        }
        forward[logical] = cand;
        reverse[cand] = logical;
        return cand;
    }

    uint16_t to_physical(uint16_t logical) {
        auto it = forward.find(logical);
        if (it != forward.end()) return it->second;
        return register_logical(logical);
    }

    uint16_t to_logical(uint16_t physical) {
        auto it = reverse.find(physical);
        if (it != reverse.end()) return it->second;
        return physical;
    }
};

/* Internal Session Struct */
struct onp_session_s {
    bool is_established = false;
    uint8_t client_priv[32];
    uint8_t client_pub[32];
    uint8_t local_nonce[16];

    uint8_t client_write_key[32];
    uint8_t server_write_key[32];
    uint32_t epoch = 0;
    uint64_t send_seq = 0;

    AntiReplay replay;
    OpcodeEngine* opcode_engine = nullptr;

    onp_session_s() {
        memset(client_priv, 0, sizeof(client_priv));
        memset(client_pub, 0, sizeof(client_pub));
        memset(local_nonce, 0, sizeof(local_nonce));
        memset(client_write_key, 0, sizeof(client_write_key));
        memset(server_write_key, 0, sizeof(server_write_key));
    }

    ~onp_session_s() {
        wipe();
    }

    void wipe() {
        is_established = false;
        crypto_wipe(client_priv, sizeof(client_priv));
        crypto_wipe(client_pub, sizeof(client_pub));
        crypto_wipe(local_nonce, sizeof(local_nonce));
        crypto_wipe(client_write_key, sizeof(client_write_key));
        crypto_wipe(server_write_key, sizeof(server_write_key));
        epoch = 0;
        send_seq = 0;
        replay.reset();
        if (opcode_engine) {
            delete opcode_engine;
            opcode_engine = nullptr;
        }
    }
};

/* C-ABI Export Implementations */

extern "C" {

ONP_API onp_session_t* onp_session_create(void) {
    return new onp_session_s();
}

ONP_API void onp_session_destroy(onp_session_t* session) {
    if (session) {
        delete session;
    }
}

ONP_API void onp_session_reset(onp_session_t* session) {
    if (session) {
        session->wipe();
    }
}

ONP_API int onp_session_is_established(const onp_session_t* session) {
    return (session && session->is_established) ? 1 : 0;
}

ONP_API int onp_session_create_syn(
    onp_session_t* session,
    uint8_t* out_buf,
    size_t max_out,
    size_t* out_len
) {
    if (!session || !out_buf || !out_len) return ONP_ERR_INVALID_PARAM;

    const size_t required_len = ONP_ENVELOPE_HEADER_LEN + ONP_PUBLIC_KEY_LEN + ONP_HANDSHAKE_NONCE_LEN; // 8 + 32 + 16 = 56
    if (max_out < required_len) return ONP_ERR_BUFFER_TOO_SMALL;

    session->wipe();

    if (!secure_random(session->client_priv, 32) || !secure_random(session->local_nonce, 16)) {
        session->wipe();
        return ONP_ERR_CRYPTO_FAILED;
    }
    crypto_x25519_public_key(session->client_pub, session->client_priv);

    uint32_t payload_len = (uint32_t)(ONP_PUBLIC_KEY_LEN + ONP_HANDSHAKE_NONCE_LEN);

    out_buf[0] = ONP_MAGIC_0;
    out_buf[1] = ONP_MAGIC_1;
    out_buf[2] = ONP_VERSION;
    out_buf[3] = ONP_FLAG_SYN;
    memcpy(out_buf + 4, &payload_len, 4);

    memcpy(out_buf + 8, session->client_pub, 32);
    memcpy(out_buf + 40, session->local_nonce, 16);

    *out_len = required_len;
    return ONP_OK;
}

ONP_API int onp_session_process_ack(
    onp_session_t* session,
    const uint8_t* ack_buf,
    size_t ack_len,
    char* err_buf,
    size_t err_max
) {
    if (!session || !ack_buf) return ONP_ERR_INVALID_PARAM;

    auto set_err = [&](const char* msg) {
        if (err_buf && err_max > 0) {
            strncpy(err_buf, msg, err_max - 1);
            err_buf[err_max - 1] = '\0';
        }
    };

    const size_t expected_payload_len = ONP_PUBLIC_KEY_LEN + ONP_HANDSHAKE_NONCE_LEN + ONP_SIGNATURE_LEN; // 32 + 16 + 64 = 112
    const size_t expected_total_len = ONP_ENVELOPE_HEADER_LEN + expected_payload_len; // 120

    if (ack_len < expected_total_len) {
        set_err("Malformed ACK: length too short.");
        return ONP_ERR_MALFORMED_FRAME;
    }

    if (ack_buf[0] != ONP_MAGIC_0 || ack_buf[1] != ONP_MAGIC_1) {
        set_err("Malformed ACK: invalid protocol magic.");
        return ONP_ERR_MALFORMED_FRAME;
    }

    if ((ack_buf[3] & ONP_FLAG_ACK) == 0) {
        set_err("Malformed ACK: missing ACK flag.");
        return ONP_ERR_MALFORMED_FRAME;
    }

    const uint8_t* host_eph_pub = ack_buf + 8;
    const uint8_t* host_nonce   = ack_buf + 40;
    const uint8_t* signature    = ack_buf + 56;

    /* Verify Ed25519 signature over Handshake Transcript:
       transcript = (ClientPubKey || ClientNonce || HostPubKey || HostNonce) = 96 bytes */
    uint8_t transcript[96];
    memcpy(transcript, session->client_pub, 32);
    memcpy(transcript + 32, session->local_nonce, 16);
    memcpy(transcript + 48, host_eph_pub, 32);
    memcpy(transcript + 80, host_nonce, 16);

    if (crypto_ed25519_check(signature, HOST_PUBLIC_KEY, transcript, sizeof(transcript)) != 0) {
        set_err("Host Ed25519 signature verification failed.");
        return ONP_ERR_SIGNATURE_FAIL;
    }

    /* Compute X25519 Shared Secret */
    uint8_t shared_secret[32];
    crypto_x25519(shared_secret, session->client_priv, host_eph_pub);

    /* HKDF Session Key Derivation:
       Salt = (ClientNonce || HostNonce)
       Info = "ONP-v1-SESSION-KEYS" */
    uint8_t salt[32];
    memcpy(salt, session->local_nonce, 16);
    memcpy(salt + 16, host_nonce, 16);

    const char* info = "ONP-v1-SESSION-KEYS";
    uint8_t okm[96];
    onp_hkdf_sha256(shared_secret, 32, salt, 32, (const uint8_t*)info, strlen(info), okm, 96);

    memcpy(session->client_write_key, okm, 32);
    memcpy(session->server_write_key, okm + 32, 32);

    uint8_t opcode_seed[32];
    memcpy(opcode_seed, okm + 64, 32);

    crypto_wipe(shared_secret, sizeof(shared_secret));
    crypto_wipe(salt, sizeof(salt));
    crypto_wipe(okm, sizeof(okm));

    /* Initialize Epoch & Opcode Engine */
    memcpy(&session->epoch, host_nonce, 4);
    session->send_seq = 0;
    session->replay.reset();

    if (session->opcode_engine) delete session->opcode_engine;
    session->opcode_engine = new OpcodeEngine(opcode_seed);

    session->is_established = true;
    return ONP_OK;
}

ONP_API int onp_session_encrypt(
    onp_session_t* session,
    uint16_t logical_opcode,
    const uint8_t* payload,
    size_t payload_len,
    uint8_t* out_buf,
    size_t max_out,
    size_t* out_len
) {
    if (!session || !out_buf || !out_len) return ONP_ERR_INVALID_PARAM;
    if (!session->is_established || !session->opcode_engine) return ONP_ERR_NOT_ESTABLISHED;

    uint16_t physical_opcode = session->opcode_engine->to_physical(logical_opcode);
    size_t plain_len = 2 + payload_len;

    size_t total_encrypted_len = ONP_NONCE_LEN + plain_len + ONP_MAC_TAG_LEN;
    size_t total_frame_len = ONP_ENVELOPE_HEADER_LEN + total_encrypted_len;

    if (max_out < total_frame_len) return ONP_ERR_BUFFER_TOO_SMALL;

    std::vector<uint8_t> plaintext(plain_len);
    plaintext[0] = (uint8_t)(physical_opcode & 0xFF);
    plaintext[1] = (uint8_t)((physical_opcode >> 8) & 0xFF);
    if (payload_len > 0 && payload) {
        memcpy(plaintext.data() + 2, payload, payload_len);
    }

    session->send_seq++;
    uint8_t nonce[ONP_NONCE_LEN];
    memcpy(nonce, &session->epoch, 4);
    memcpy(nonce + 4, &session->send_seq, 8);

    uint8_t enc_header[ONP_ENVELOPE_HEADER_LEN];
    enc_header[0] = ONP_MAGIC_0;
    enc_header[1] = ONP_MAGIC_1;
    enc_header[2] = ONP_VERSION;
    enc_header[3] = ONP_FLAG_ENCRYPTED;
    uint32_t enc_payload_len = (uint32_t)total_encrypted_len;
    memcpy(enc_header + 4, &enc_payload_len, 4);

    std::vector<uint8_t> ciphertext(plain_len);
    uint8_t mac_tag[ONP_MAC_TAG_LEN];

    ietf_aead_lock(
        ciphertext.data(),
        mac_tag,
        session->client_write_key,
        nonce,
        enc_header,
        ONP_ENVELOPE_HEADER_LEN,
        plaintext.data(),
        plain_len
    );

    memcpy(out_buf, enc_header, ONP_ENVELOPE_HEADER_LEN);
    memcpy(out_buf + ONP_ENVELOPE_HEADER_LEN, nonce, ONP_NONCE_LEN);
    memcpy(out_buf + ONP_ENVELOPE_HEADER_LEN + ONP_NONCE_LEN, ciphertext.data(), plain_len);
    memcpy(out_buf + ONP_ENVELOPE_HEADER_LEN + ONP_NONCE_LEN + plain_len, mac_tag, ONP_MAC_TAG_LEN);

    *out_len = total_frame_len;
    return ONP_OK;
}

ONP_API int onp_session_decrypt(
    onp_session_t* session,
    const uint8_t* frame_buf,
    size_t frame_len,
    uint16_t* out_opcode,
    uint8_t* out_payload,
    size_t max_payload,
    size_t* out_payload_len,
    char* err_buf,
    size_t err_max
) {
    if (!session || !frame_buf || !out_opcode || !out_payload || !out_payload_len) return ONP_ERR_INVALID_PARAM;
    if (!session->is_established || !session->opcode_engine) return ONP_ERR_NOT_ESTABLISHED;

    auto set_err = [&](const char* msg) {
        if (err_buf && err_max > 0) {
            strncpy(err_buf, msg, err_max - 1);
            err_buf[err_max - 1] = '\0';
        }
    };

    const size_t min_len = ONP_ENVELOPE_HEADER_LEN + ONP_NONCE_LEN + ONP_MAC_TAG_LEN + 2;
    if (frame_len < min_len) {
        set_err("Frame too short for ONP encrypted envelope.");
        return ONP_ERR_MALFORMED_FRAME;
    }

    if (frame_buf[0] != ONP_MAGIC_0 || frame_buf[1] != ONP_MAGIC_1) {
        set_err("Invalid ONP protocol magic.");
        return ONP_ERR_MALFORMED_FRAME;
    }

    if ((frame_buf[3] & ONP_FLAG_ENCRYPTED) == 0) {
        set_err("Frame is not flagged as encrypted.");
        return ONP_ERR_MALFORMED_FRAME;
    }

    uint32_t payload_len = 0;
    memcpy(&payload_len, frame_buf + 4, 4);
    if (frame_len != ONP_ENVELOPE_HEADER_LEN + payload_len) {
        set_err("Frame size mismatch with header length.");
        return ONP_ERR_MALFORMED_FRAME;
    }

    const uint8_t* nonce = frame_buf + ONP_ENVELOPE_HEADER_LEN;
    uint64_t sequence = 0;
    memcpy(&sequence, nonce + 4, 8);

    if (!session->replay.check(sequence)) {
        set_err("Replay check failed: duplicate or out-of-order sequence.");
        return ONP_ERR_REPLAY_DETECTED;
    }

    size_t cipher_len = payload_len - ONP_NONCE_LEN - ONP_MAC_TAG_LEN;
    const uint8_t* ciphertext = frame_buf + ONP_ENVELOPE_HEADER_LEN + ONP_NONCE_LEN;
    const uint8_t* tag = ciphertext + cipher_len;

    std::vector<uint8_t> plaintext(cipher_len);
    if (ietf_aead_unlock(
            plaintext.data(),
            tag,
            session->server_write_key,
            nonce,
            frame_buf,
            ONP_ENVELOPE_HEADER_LEN,
            ciphertext,
            cipher_len) != 0) {
        set_err("Poly1305 MAC verification failed.");
        return ONP_ERR_CRYPTO_FAILED;
    }

    session->replay.commit(sequence);

    uint16_t physical_opcode = (uint16_t)plaintext[0] | ((uint16_t)plaintext[1] << 8);
    *out_opcode = session->opcode_engine->to_logical(physical_opcode);

    size_t actual_payload_len = (cipher_len > 2) ? (cipher_len - 2) : 0;
    if (max_payload < actual_payload_len) {
        set_err("User buffer too small for decrypted payload.");
        return ONP_ERR_BUFFER_TOO_SMALL;
    }

    if (actual_payload_len > 0) {
        memcpy(out_payload, plaintext.data() + 2, actual_payload_len);
    }
    *out_payload_len = actual_payload_len;

    return ONP_OK;
}

} /* extern "C" */
