#ifndef ONP_SDK_SHA256_H
#define ONP_SDK_SHA256_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t buffer[64];
} onp_sha256_ctx;

void onp_sha256_init(onp_sha256_ctx* ctx);
void onp_sha256_update(onp_sha256_ctx* ctx, const uint8_t* data, size_t len);
void onp_sha256_final(onp_sha256_ctx* ctx, uint8_t hash[32]);
void onp_sha256(const uint8_t* data, size_t len, uint8_t hash[32]);

void onp_hmac_sha256(const uint8_t* key, size_t key_len,
                     const uint8_t* data, size_t data_len,
                     uint8_t out[32]);

void onp_hkdf_sha256(const uint8_t* ikm, size_t ikm_len,
                     const uint8_t* salt, size_t salt_len,
                     const uint8_t* info, size_t info_len,
                     uint8_t* okm, size_t okm_len);

#ifdef __cplusplus
}
#endif

#endif /* ONP_SDK_SHA256_H */
