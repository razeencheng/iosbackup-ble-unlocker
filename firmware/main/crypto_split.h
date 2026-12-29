#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "app_types.h"

void iosbk_zeroize(void *buf, size_t len);
bool iosbk_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);
bool iosbk_is_all_zero(const uint8_t *buf, size_t len);
uint32_t iosbk_crc32(const uint8_t *data, size_t len);

/* Strict RFC 4648 Standard Base64 (with '=' padding, rejects whitespace). */
bool iosbk_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len);
bool iosbk_b64_decode_strict(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len);

bool iosbk_validate_device_hash(const char *hash);
bool iosbk_validate_key_id(const char *key_id);
bool iosbk_validate_passcode(const char *pass, size_t len, iosbk_passcode_mode_t mode);
bool iosbk_validate_ble_passkey(const char *pin);

bool iosbk_parse_whsec(const char *whsec, uint8_t *out, size_t out_cap, size_t *out_len);
bool iosbk_parse_auth_share(const char *hdr, uint8_t out_share[IOSBK_SHARE_LEN]);

bool iosbk_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
bool iosbk_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t data_len,
                       uint8_t out[32]);

/* Standard Webhooks v1.0.0 verification across up to 2 keys (primary + optional secondary). */
bool iosbk_verify_webhook_sig(const char *msg_id,
                              const char *ts_str,
                              const uint8_t *body, size_t body_len,
                              const char *sig_header,
                              const uint8_t *k1, size_t k1_len,
                              const uint8_t *k2, size_t k2_len);

/* Auto-Authorization Protocol v1 Split-Knowledge HKDF-SHA256 + AES-256-GCM 64B fixed block. */
bool iosbk_derive_dek(const uint8_t share_a[IOSBK_SHARE_LEN],
                      const uint8_t share_b[IOSBK_SHARE_LEN],
                      const uint8_t salt[IOSBK_SALT_LEN],
                      const char *device_id_hash,
                      const char *key_id,
                      uint8_t out_dek[IOSBK_DEK_LEN]);

bool iosbk_seal_passcode64(const uint8_t dek[IOSBK_DEK_LEN],
                           const uint8_t nonce[IOSBK_NONCE_LEN],
                           const char *passcode, size_t passcode_len,
                           const char *device_id_hash,
                           iosbk_passcode_mode_t mode,
                           const char *key_id,
                           uint8_t out_ct[IOSBK_CT_LEN],
                           uint8_t out_tag[IOSBK_TAG_LEN]);

bool iosbk_open_passcode64(const uint8_t dek[IOSBK_DEK_LEN],
                           const uint8_t nonce[IOSBK_NONCE_LEN],
                           const uint8_t ct[IOSBK_CT_LEN],
                           const uint8_t tag[IOSBK_TAG_LEN],
                           const char *device_id_hash,
                           iosbk_passcode_mode_t mode,
                           const char *key_id,
                           char out_passcode[64],
                           size_t *out_len);
