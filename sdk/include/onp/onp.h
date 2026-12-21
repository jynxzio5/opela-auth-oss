#ifndef ONP_SDK_H
#define ONP_SDK_H

#include <stdint.h>
#include <stddef.h>

#if defined(_WIN32) || defined(_WIN64)
#  if defined(ONP_BUILD_DLL)
#    define ONP_API __declspec(dllexport)
#  elif defined(ONP_USE_DLL)
#    define ONP_API __declspec(dllimport)
#  else
#    define ONP_API
#  endif
#else
#  if defined(__GNUC__) && __GNUC__ >= 4
#    define ONP_API __attribute__((visibility("default")))
#  else
#    define ONP_API
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol Constants */
#define ONP_MAGIC_0             0x4F
#define ONP_MAGIC_1             0x4E
#define ONP_VERSION             1

#define ONP_ENVELOPE_HEADER_LEN 8
#define ONP_NONCE_LEN           12
#define ONP_MAC_TAG_LEN         16
#define ONP_PUBLIC_KEY_LEN      32
#define ONP_HANDSHAKE_NONCE_LEN 16
#define ONP_SIGNATURE_LEN       64

/* Protocol Flags */
#define ONP_FLAG_SYN            0x01
#define ONP_FLAG_ACK            0x02
#define ONP_FLAG_ENCRYPTED      0x08
#define ONP_FLAG_HEARTBEAT      0x10
#define ONP_FLAG_TERMINATE      0x80

/* Standard Logical Opcodes */
#define ONP_OP_SYS_PING         0x0001
#define ONP_OP_SYS_PONG         0x0002
#define ONP_OP_SYS_DISCONNECT   0x0003
#define ONP_OP_AUTH_TOKEN       0x0010
#define ONP_OP_AUTH_RESULT      0x0011
#define ONP_OP_LOBBY_JOIN       0x0020
#define ONP_OP_LOBBY_STATE      0x0021
#define ONP_OP_CLOUD_SAVE_PUT   0x0030
#define ONP_OP_CLOUD_SAVE_GET   0x0031
#define ONP_OP_RPC_CALL         0x0050
#define ONP_OP_RPC_REPLY        0x0051
#define ONP_OP_GET_PRODUCTS     0x0070
#define ONP_OP_GET_MANIFEST     0x0072
#define ONP_OP_TUNNEL           0x0080
#define ONP_OP_GENERIC_JSON     0x00FF

/* Return error codes */
#define ONP_OK                  0
#define ONP_ERR_INVALID_PARAM   -1
#define ONP_ERR_NOT_ESTABLISHED -2
#define ONP_ERR_BUFFER_TOO_SMALL -3
#define ONP_ERR_CRYPTO_FAILED   -4
#define ONP_ERR_MALFORMED_FRAME -5
#define ONP_ERR_REPLAY_DETECTED -6
#define ONP_ERR_SIGNATURE_FAIL  -7

/* Opaque Session Handle */
typedef struct onp_session_s onp_session_t;

/**
 * Creates a new ONP session instance.
 * Must be freed with onp_session_destroy().
 */
ONP_API onp_session_t* onp_session_create(void);

/**
 * Destroys an ONP session instance and securely wipes sensitive keys.
 */
ONP_API void onp_session_destroy(onp_session_t* session);

/**
 * Resets the session state back to uninitialized.
 */
ONP_API void onp_session_reset(onp_session_t* session);

/**
 * Returns 1 if handshake is completed and cryptographic session is established, 0 otherwise.
 */
ONP_API int onp_session_is_established(const onp_session_t* session);

/**
 * Generates an ONP Handshake SYN frame (ClientHello) to send to the gateway.
 * Frame format: Magic (2) + Ver (1) + Flags=SYN (1) + Len (4) + EphemeralPubKey (32) + Nonce (16) = 56 bytes.
 */
ONP_API int onp_session_create_syn(
    onp_session_t* session,
    uint8_t* out_buf,
    size_t max_out,
    size_t* out_len
);

/**
 * Processes an ONP Handshake ACK frame received from the gateway.
 * Verifies the Ed25519 signature of the transcript, derives session keys via HKDF,
 * and initializes the rolling opcode translation table.
 */
ONP_API int onp_session_process_ack(
    onp_session_t* session,
    const uint8_t* ack_buf,
    size_t ack_len,
    char* err_buf,
    size_t err_max
);

/**
 * Encrypts a payload into an ONP secure envelope frame.
 * Automatically translates the logical opcode into a dynamic physical opcode,
 * generates the 12-byte nonce, increments the sequence counter, and seals with ChaCha20-Poly1305.
 */
ONP_API int onp_session_encrypt(
    onp_session_t* session,
    uint16_t logical_opcode,
    const uint8_t* payload,
    size_t payload_len,
    uint8_t* out_buf,
    size_t max_out,
    size_t* out_len
);

/**
 * Decrypts and authenticates an ONP secure envelope frame.
 * Validates the 64-frame anti-replay sliding window, checks the Poly1305 MAC tag,
 * decrypts the ciphertext, and reverses the physical opcode back to its logical opcode.
 */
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
);

#ifdef __cplusplus
}
#endif

#endif /* ONP_SDK_H */
