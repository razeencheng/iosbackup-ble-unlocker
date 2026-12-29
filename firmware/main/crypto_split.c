#include "crypto_split.h"

#include <stdio.h>
#include <string.h>

#ifdef ESP_PLATFORM
#include "mbedtls/build_info.h"
#include "mbedtls/platform_util.h"
#if MBEDTLS_VERSION_MAJOR >= 4
#include "psa/crypto.h"
#else
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#endif
#endif

void iosbk_zeroize(void *buf, size_t len)
{
    if (!buf || len == 0) return;
#ifdef ESP_PLATFORM
    mbedtls_platform_zeroize(buf, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)buf;
    while (len--) {
        *p++ = 0;
    }
#endif
}

bool iosbk_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool iosbk_is_all_zero(const uint8_t *buf, size_t len)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= buf[i];
    }
    return acc == 0;
}

uint32_t iosbk_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

/* --- Strict RFC 4648 Standard Base64 --- */
static const char B64_ENC[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

bool iosbk_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len)
{
    size_t need = ((in_len + 2) / 3) * 4;
    if (!out || out_cap < need + 1) return false;
    size_t o = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1 < in_len) v |= ((uint32_t)in[i + 1]) << 8;
        if (i + 2 < in_len) v |= ((uint32_t)in[i + 2]);
        out[o++] = B64_ENC[(v >> 18) & 0x3F];
        out[o++] = B64_ENC[(v >> 12) & 0x3F];
        out[o++] = (i + 1 < in_len) ? B64_ENC[(v >> 6) & 0x3F] : '=';
        out[o++] = (i + 2 < in_len) ? B64_ENC[v & 0x3F] : '=';
    }
    out[o] = '\0';
    if (out_len) *out_len = o;
    return true;
}

static int b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool iosbk_b64_decode_strict(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!in || !out || !out_len) return false;
    if (in_len == 0) {
        *out_len = 0;
        return true;
    }
    if ((in_len & 3U) != 0) return false;

    size_t o = 0;
    for (size_t i = 0; i < in_len; i += 4) {
        int a = b64_val((unsigned char)in[i]);
        int b = b64_val((unsigned char)in[i + 1]);
        if (a < 0 || b < 0) return false;

        bool pad2 = (in[i + 2] == '=');
        bool pad3 = (in[i + 3] == '=');
        if ((pad2 || pad3) && (i + 4 != in_len)) return false;
        if (pad2 && !pad3) return false;

        int c = pad2 ? 0 : b64_val((unsigned char)in[i + 2]);
        int d = pad3 ? 0 : b64_val((unsigned char)in[i + 3]);
        if (c < 0 || d < 0) return false;

        /* Strict trailing zero-bit checks per RFC 4648 */
        if (pad2 && ((b & 0x0F) != 0)) return false;
        if (pad3 && !pad2 && ((c & 0x03) != 0)) return false;

        if (o >= out_cap) return false;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
        if (!pad2) {
            if (o >= out_cap) return false;
            out[o++] = (uint8_t)(((b & 0x0F) << 4) | (c >> 2));
        }
        if (!pad3) {
            if (o >= out_cap) return false;
            out[o++] = (uint8_t)(((c & 0x03) << 6) | d);
        }
    }
    *out_len = o;
    return true;
}

/* --- Validators --- */
bool iosbk_validate_device_hash(const char *hash)
{
    if (!hash || strlen(hash) != IOSBK_DEVICE_HASH_LEN) return false;
    if (memcmp(hash, "sha256:", 7) != 0) return false;
    for (size_t i = 7; i < IOSBK_DEVICE_HASH_LEN; i++) {
        char c = hash[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

bool iosbk_validate_key_id(const char *key_id)
{
    if (!key_id) return false;
    size_t n = strlen(key_id);
    if (n == 0 || n > IOSBK_KEY_ID_MAX) return false;
    char first = key_id[0];
    if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9'))) return false;
    for (size_t i = 1; i < n; i++) {
        char c = key_id[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

bool iosbk_validate_passcode(const char *pass, size_t len, iosbk_passcode_mode_t mode)
{
    if (!pass || len < 4 || len > 63) return false;
    if (mode == IOSBK_MODE_NUMERIC_4 && len != 4) return false;
    if (mode == IOSBK_MODE_NUMERIC_6 && len != 6) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)pass[i];
        if (mode == IOSBK_MODE_ALPHANUMERIC) {
            if (c < 0x20 || c > 0x7E) return false;
        } else {
            if (c < '0' || c > '9') return false;
        }
    }
    return true;
}

bool iosbk_validate_ble_passkey(const char *pin)
{
    if (!pin || strlen(pin) != 6) return false;
    for (int i = 0; i < 6; i++) {
        if (pin[i] < '0' || pin[i] > '9') return false;
    }
    if (memcmp(pin, "000000", 6) == 0 || memcmp(pin, "111111", 6) == 0 ||
        memcmp(pin, "123456", 6) == 0 || memcmp(pin, "654321", 6) == 0 ||
        memcmp(pin, "999999", 6) == 0) {
        return false;
    }
    return true;
}

bool iosbk_parse_whsec(const char *whsec, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!whsec || !out || !out_len) return false;
    if (strncmp(whsec, "whsec_", 6) != 0) return false;
    const char *b64 = whsec + 6;
    size_t decoded_len = 0;
    if (!iosbk_b64_decode_strict(b64, strlen(b64), out, out_cap, &decoded_len)) {
        return false;
    }
    if (decoded_len < IOSBK_HMAC_MIN_LEN || decoded_len > IOSBK_HMAC_MAX_LEN) {
        iosbk_zeroize(out, decoded_len);
        return false;
    }
    if (iosbk_is_all_zero(out, decoded_len)) {
        return false;
    }
    *out_len = decoded_len;
    return true;
}

bool iosbk_parse_auth_share(const char *hdr, uint8_t out_share[IOSBK_SHARE_LEN])
{
    if (!hdr || !out_share) return false;
    while (*hdr == ' ' || *hdr == '\t') hdr++;
    if (strncmp(hdr, "v1,", 3) != 0) return false;
    const char *b64 = hdr + 3;
    size_t len = strlen(b64);
    while (len > 0 && (b64[len - 1] == ' ' || b64[len - 1] == '\t' || b64[len - 1] == '\r' || b64[len - 1] == '\n')) {
        len--;
    }
    size_t decoded_len = 0;
    if (!iosbk_b64_decode_strict(b64, len, out_share, IOSBK_SHARE_LEN, &decoded_len) ||
        decoded_len != IOSBK_SHARE_LEN) {
        iosbk_zeroize(out_share, IOSBK_SHARE_LEN);
        return false;
    }
    if (iosbk_is_all_zero(out_share, IOSBK_SHARE_LEN)) {
        return false;
    }
    return true;
}

/* =========================================================================
 * Crypto Primitives Backend:
 *  - ESP_PLATFORM + Mbed TLS 4.x (ESP-IDF v6.0+): TF-PSA-Crypto
 *  - ESP_PLATFORM + Mbed TLS 3.x (ESP-IDF v5.4):  mbedtls_*
 *  - Host Unity tests (non-ESP_PLATFORM):          Self-contained FIPS-180-4 SHA-256 + FIPS-197 AES-256-GCM
 * ========================================================================= */

#if defined(ESP_PLATFORM) && (MBEDTLS_VERSION_MAJOR >= 4)

bool iosbk_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    size_t hash_len = 0;
    psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256, data, len, out, 32, &hash_len);
    return (st == PSA_SUCCESS && hash_len == 32);
}

bool iosbk_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t data_len,
                       uint8_t out[32])
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attr, key_len * 8);

    mbedtls_svc_key_id_t kid = MBEDTLS_SVC_KEY_ID_INIT;
    psa_status_t st = psa_import_key(&attr, key, key_len, &kid);
    psa_reset_key_attributes(&attr);
    if (st != PSA_SUCCESS) return false;

    size_t mac_len = 0;
    st = psa_mac_compute(kid, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                         data, data_len, out, 32, &mac_len);
    psa_destroy_key(kid);
    return (st == PSA_SUCCESS && mac_len == 32);
}

static bool aes256_gcm_crypt(bool encrypt,
                             const uint8_t key[32],
                             const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *in, size_t len,
                             uint8_t *out,
                             uint8_t tag[16])
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_GCM);
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);

    mbedtls_svc_key_id_t kid = MBEDTLS_SVC_KEY_ID_INIT;
    psa_status_t st = psa_import_key(&attr, key, 32, &kid);
    psa_reset_key_attributes(&attr);
    if (st != PSA_SUCCESS) return false;

    uint8_t combined[IOSBK_CT_LEN + IOSBK_TAG_LEN];
    size_t out_len = 0;
    bool ok = false;

    if (encrypt) {
        st = psa_aead_encrypt(kid, PSA_ALG_GCM, nonce, 12,
                              aad, aad_len, in, len,
                              combined, sizeof(combined), &out_len);
        if (st == PSA_SUCCESS && out_len == len + IOSBK_TAG_LEN) {
            memcpy(out, combined, len);
            memcpy(tag, combined + len, IOSBK_TAG_LEN);
            ok = true;
        }
    } else {
        memcpy(combined, in, len);
        memcpy(combined + len, tag, IOSBK_TAG_LEN);
        st = psa_aead_decrypt(kid, PSA_ALG_GCM, nonce, 12,
                              aad, aad_len, combined, len + IOSBK_TAG_LEN,
                              out, len, &out_len);
        if (st == PSA_SUCCESS && out_len == len) {
            ok = true;
        }
    }

    iosbk_zeroize(combined, sizeof(combined));
    psa_destroy_key(kid);
    return ok;
}

#elif defined(ESP_PLATFORM)

bool iosbk_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    return mbedtls_sha256(data, len, out, 0) == 0;
}

bool iosbk_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t data_len,
                       uint8_t out[32])
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;
    return mbedtls_md_hmac(md, key, key_len, data, data_len, out) == 0;
}

static bool aes256_gcm_crypt(bool encrypt,
                             const uint8_t key[32],
                             const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *in, size_t len,
                             uint8_t *out,
                             uint8_t tag[16])
{
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0) {
        if (encrypt) {
            rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, len,
                                           nonce, 12, aad, aad_len, in, out, 16, tag);
        } else {
            rc = mbedtls_gcm_auth_decrypt(&gcm, len, nonce, 12, aad, aad_len,
                                          tag, 16, in, out);
        }
    }
    mbedtls_gcm_free(&gcm);
    return rc == 0;
}

#else /* Host-only portable FIPS-180-4 SHA-256 + FIPS-197 AES-256-GCM */

static inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

static const uint32_t SHA256_K[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

typedef struct {
    uint32_t h[8];
    uint8_t  buf[64];
    size_t   buf_len;
    uint64_t total_bits;
} host_sha256_ctx_t;

static void host_sha256_block(uint32_t h[8], const uint8_t b[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)b[i*4] << 24) | ((uint32_t)b[i*4+1] << 16) |
               ((uint32_t)b[i*4+2] << 8) | (uint32_t)b[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0], b0=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b0) ^ (a & c) ^ (b0 & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b0; b0 = a; a = t1 + t2;
    }
    h[0]+=a; h[1]+=b0; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static void host_sha256_init(host_sha256_ctx_t *ctx)
{
    static const uint32_t iv[8] = {
        0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
        0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U
    };
    memcpy(ctx->h, iv, sizeof(iv));
    ctx->buf_len = 0;
    ctx->total_bits = 0;
}

static void host_sha256_update(host_sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    ctx->total_bits += (uint64_t)len * 8ULL;
    size_t i = 0;
    if (ctx->buf_len > 0) {
        size_t take = 64 - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        i += take;
        if (ctx->buf_len == 64) {
            host_sha256_block(ctx->h, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (i + 64 <= len) {
        host_sha256_block(ctx->h, data + i);
        i += 64;
    }
    if (i < len) {
        memcpy(ctx->buf, data + i, len - i);
        ctx->buf_len = len - i;
    }
}

static void host_sha256_finish(host_sha256_ctx_t *ctx, uint8_t out[32])
{
    ctx->buf[ctx->buf_len++] = 0x80;
    if (ctx->buf_len > 56) {
        memset(ctx->buf + ctx->buf_len, 0, 64 - ctx->buf_len);
        host_sha256_block(ctx->h, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56 - ctx->buf_len);
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(ctx->total_bits >> (56 - i * 8));
    }
    host_sha256_block(ctx->h, ctx->buf);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(ctx->h[i] >> 24);
        out[i*4+1] = (uint8_t)(ctx->h[i] >> 16);
        out[i*4+2] = (uint8_t)(ctx->h[i] >> 8);
        out[i*4+3] = (uint8_t)(ctx->h[i]);
    }
}

bool iosbk_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    host_sha256_ctx_t ctx;
    host_sha256_init(&ctx);
    host_sha256_update(&ctx, data, len);
    host_sha256_finish(&ctx, out);
    return true;
}

bool iosbk_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t data_len,
                       uint8_t out[32])
{
    uint8_t kpad[64];
    memset(kpad, 0, sizeof(kpad));
    if (key_len > 64) {
        iosbk_sha256(key, key_len, kpad);
    } else {
        memcpy(kpad, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = kpad[i] ^ 0x36;
        opad[i] = kpad[i] ^ 0x5C;
    }
    uint8_t inner[32];
    host_sha256_ctx_t ctx;
    host_sha256_init(&ctx);
    host_sha256_update(&ctx, ipad, 64);
    host_sha256_update(&ctx, data, data_len);
    host_sha256_finish(&ctx, inner);

    host_sha256_init(&ctx);
    host_sha256_update(&ctx, opad, 64);
    host_sha256_update(&ctx, inner, 32);
    host_sha256_finish(&ctx, out);
    iosbk_zeroize(kpad, sizeof(kpad));
    iosbk_zeroize(ipad, sizeof(ipad));
    iosbk_zeroize(opad, sizeof(opad));
    return true;
}

/* FIPS-197 AES-256 + NIST SP 800-38D GCM (host test backend only) */
static const uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static inline uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1B : 0x00)); }

static void aes256_expand(const uint8_t key[32], uint8_t rk[240])
{
    memcpy(rk, key, 32);
    uint8_t rcon = 1;
    for (int i = 32; i < 240; i += 4) {
        uint8_t t[4] = { rk[i-4], rk[i-3], rk[i-2], rk[i-1] };
        if (i % 32 == 0) {
            uint8_t tmp = t[0];
            t[0] = AES_SBOX[t[1]] ^ rcon;
            t[1] = AES_SBOX[t[2]];
            t[2] = AES_SBOX[t[3]];
            t[3] = AES_SBOX[tmp];
            rcon = xtime(rcon);
        } else if (i % 32 == 16) {
            for (int k = 0; k < 4; k++) t[k] = AES_SBOX[t[k]];
        }
        for (int k = 0; k < 4; k++) rk[i + k] = rk[i - 32 + k] ^ t[k];
    }
}

static void aes256_encrypt_block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int r = 1; r <= 14; r++) {
        for (int i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
        uint8_t t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (r < 14) {
            for (int c = 0; c < 4; c++) {
                uint8_t *col = s + c * 4;
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                uint8_t xr = a0 ^ a1 ^ a2 ^ a3;
                col[0] ^= xr ^ xtime(a0 ^ a1);
                col[1] ^= xr ^ xtime(a1 ^ a2);
                col[2] ^= xr ^ xtime(a2 ^ a3);
                col[3] ^= xr ^ xtime(a3 ^ a0);
            }
        }
        const uint8_t *rkp = rk + r * 16;
        for (int i = 0; i < 16; i++) s[i] ^= rkp[i];
    }
    memcpy(out, s, 16);
}

static void ghash_mul(const uint8_t x[16], const uint8_t y[16], uint8_t z[16])
{
    uint8_t v[16];
    memcpy(v, y, 16);
    memset(z, 0, 16);
    for (int i = 0; i < 128; i++) {
        if ((x[i >> 3] >> (7 - (i & 7))) & 1) {
            for (int k = 0; k < 16; k++) z[k] ^= v[k];
        }
        uint8_t lsb = v[15] & 1;
        for (int k = 15; k > 0; k--) v[k] = (uint8_t)((v[k] >> 1) | (v[k - 1] << 7));
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xE1;
    }
}

static void ghash_update(const uint8_t h[16], uint8_t y[16], const uint8_t *data, size_t len)
{
    uint8_t blk[16];
    for (size_t i = 0; i < len; i += 16) {
        size_t take = (len - i >= 16) ? 16 : (len - i);
        memset(blk, 0, 16);
        memcpy(blk, data + i, take);
        for (int k = 0; k < 16; k++) y[k] ^= blk[k];
        uint8_t next[16];
        ghash_mul(y, h, next);
        memcpy(y, next, 16);
    }
}

static void inc32(uint8_t cb[16])
{
    uint32_t v = ((uint32_t)cb[12] << 24) | ((uint32_t)cb[13] << 16) |
                 ((uint32_t)cb[14] << 8) | (uint32_t)cb[15];
    v++;
    cb[12] = (uint8_t)(v >> 24);
    cb[13] = (uint8_t)(v >> 16);
    cb[14] = (uint8_t)(v >> 8);
    cb[15] = (uint8_t)(v);
}

static bool aes256_gcm_crypt(bool encrypt,
                             const uint8_t key[32],
                             const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *in, size_t len,
                             uint8_t *out,
                             uint8_t tag[16])
{
    uint8_t rk[240], h[16], zero[16] = {0};
    aes256_expand(key, rk);
    aes256_encrypt_block(rk, zero, h);

    uint8_t j0[16] = {0};
    memcpy(j0, nonce, 12);
    j0[15] = 1;

    uint8_t cb[16];
    memcpy(cb, j0, 16);

    uint8_t y[16] = {0};
    ghash_update(h, y, aad, aad_len);

    if (!encrypt) {
        ghash_update(h, y, in, len);
    }

    uint8_t ks[16];
    for (size_t i = 0; i < len; i += 16) {
        inc32(cb);
        aes256_encrypt_block(rk, cb, ks);
        size_t take = (len - i >= 16) ? 16 : (len - i);
        for (size_t k = 0; k < take; k++) {
            out[i + k] = in[i + k] ^ ks[k];
        }
    }

    if (encrypt) {
        ghash_update(h, y, out, len);
    }

    uint8_t len_blk[16];
    uint64_t aad_bits = (uint64_t)aad_len * 8ULL;
    uint64_t ct_bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) {
        len_blk[i]     = (uint8_t)(aad_bits >> (56 - i * 8));
        len_blk[8 + i] = (uint8_t)(ct_bits >> (56 - i * 8));
    }
    ghash_update(h, y, len_blk, 16);

    uint8_t s0[16], calc_tag[16];
    aes256_encrypt_block(rk, j0, s0);
    for (int i = 0; i < 16; i++) calc_tag[i] = y[i] ^ s0[i];

    iosbk_zeroize(rk, sizeof(rk));
    iosbk_zeroize(ks, sizeof(ks));

    if (encrypt) {
        memcpy(tag, calc_tag, 16);
        return true;
    }
    if (!iosbk_ct_equal(calc_tag, tag, 16)) {
        iosbk_zeroize(out, len);
        return false;
    }
    return true;
}

#endif

/* --- Standard Webhooks v1.0.0 Verification --- */
static bool valid_msg_id(const char *id)
{
    if (!id) return false;
    size_t n = strlen(id);
    if (n == 0 || n > 128) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)id[i];
        if (c <= 0x20 || c >= 0x7F || c == '.') return false;
    }
    return true;
}

bool iosbk_verify_webhook_sig(const char *msg_id,
                              const char *ts_str,
                              const uint8_t *body, size_t body_len,
                              const char *sig_header,
                              const uint8_t *k1, size_t k1_len,
                              const uint8_t *k2, size_t k2_len)
{
    if (!valid_msg_id(msg_id) || !ts_str || !sig_header) return false;
    size_t ts_len = strlen(ts_str);
    if (ts_len == 0 || ts_len > 20) return false;
    for (size_t i = 0; i < ts_len; i++) {
        if (ts_str[i] < '0' || ts_str[i] > '9') return false;
    }
    if ((!k1 || k1_len < IOSBK_HMAC_MIN_LEN) && (!k2 || k2_len < IOSBK_HMAC_MIN_LEN)) {
        return false;
    }
    if (body_len > 2048) return false;

    /* Construct id + "." + ts + "." + rawBody on stack (max ~2200 B). */
    uint8_t msg[2220];
    size_t id_len = strlen(msg_id);
    size_t total = id_len + 1 + ts_len + 1 + body_len;
    if (total > sizeof(msg)) return false;

    size_t pos = 0;
    memcpy(msg + pos, msg_id, id_len); pos += id_len;
    msg[pos++] = '.';
    memcpy(msg + pos, ts_str, ts_len); pos += ts_len;
    msg[pos++] = '.';
    if (body && body_len > 0) {
        memcpy(msg + pos, body, body_len);
        pos += body_len;
    }

    uint8_t mac1[32], mac2[32];
    bool has1 = (k1 && k1_len >= IOSBK_HMAC_MIN_LEN) && iosbk_hmac_sha256(k1, k1_len, msg, pos, mac1);
    bool has2 = (k2 && k2_len >= IOSBK_HMAC_MIN_LEN) && iosbk_hmac_sha256(k2, k2_len, msg, pos, mac2);
    iosbk_zeroize(msg, pos);
    if (!has1 && !has2) return false;

    bool matched = false;
    const char *p = sig_header;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') break;
        const char *tok_start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t') p++;
        size_t tok_len = (size_t)(p - tok_start);
        if (tok_len > 3 && memcmp(tok_start, "v1,", 3) == 0) {
            uint8_t got[32];
            size_t got_len = 0;
            if (iosbk_b64_decode_strict(tok_start + 3, tok_len - 3, got, sizeof(got), &got_len) &&
                got_len == 32) {
                if (has1 && iosbk_ct_equal(got, mac1, 32)) matched = true;
                if (has2 && iosbk_ct_equal(got, mac2, 32)) matched = true;
            }
        }
    }

    iosbk_zeroize(mac1, sizeof(mac1));
    iosbk_zeroize(mac2, sizeof(mac2));
    return matched;
}

/* --- RFC-5869 HKDF-SHA256 (32-byte single-block expand) --- */
bool iosbk_derive_dek(const uint8_t share_a[IOSBK_SHARE_LEN],
                      const uint8_t share_b[IOSBK_SHARE_LEN],
                      const uint8_t salt[IOSBK_SALT_LEN],
                      const char *device_id_hash,
                      const char *key_id,
                      uint8_t out_dek[IOSBK_DEK_LEN])
{
    if (!share_a || !share_b || !salt || !out_dek) return false;
    if (!iosbk_validate_device_hash(device_id_hash) || !iosbk_validate_key_id(key_id)) return false;

    uint8_t ikm[IOSBK_SHARE_LEN * 2];
    memcpy(ikm, share_a, IOSBK_SHARE_LEN);
    memcpy(ikm + IOSBK_SHARE_LEN, share_b, IOSBK_SHARE_LEN);

    /* HKDF-Extract: PRK = HMAC-SHA256(salt, IKM) */
    uint8_t prk[32];
    bool ok = iosbk_hmac_sha256(salt, IOSBK_SALT_LEN, ikm, sizeof(ikm), prk);
    iosbk_zeroize(ikm, sizeof(ikm));
    if (!ok) {
        iosbk_zeroize(prk, sizeof(prk));
        return false;
    }

    /* HKDF-Expand (L=32 => single block T(1) = HMAC-SHA256(PRK, info || 0x01)) */
    char info_buf[160];
    int info_len = snprintf(info_buf, sizeof(info_buf) - 1,
                            "iosbackup-autoauth-v1:dek:%s:%s",
                            device_id_hash, key_id);
    if (info_len <= 0 || (size_t)info_len >= sizeof(info_buf) - 1) {
        iosbk_zeroize(prk, sizeof(prk));
        iosbk_zeroize(info_buf, sizeof(info_buf));
        return false;
    }
    info_buf[info_len] = 0x01;
    ok = iosbk_hmac_sha256(prk, sizeof(prk), (const uint8_t *)info_buf, (size_t)info_len + 1, out_dek);
    iosbk_zeroize(prk, sizeof(prk));
    iosbk_zeroize(info_buf, sizeof(info_buf));
    if (!ok) {
        iosbk_zeroize(out_dek, IOSBK_DEK_LEN);
    }
    return ok;
}

static int build_aad(const char *device_id_hash, iosbk_passcode_mode_t mode,
                     const char *key_id, char *out, size_t out_cap)
{
    const char *mstr = iosbk_passcode_mode_str(mode);
    if (!mstr || strcmp(mstr, "unknown") == 0) return -1;
    int n = snprintf(out, out_cap, "iosbackup-autoauth-v1|aad|%s|%s|%s",
                     device_id_hash, mstr, key_id);
    if (n <= 0 || (size_t)n >= out_cap) return -1;
    return n;
}

bool iosbk_seal_passcode64(const uint8_t dek[IOSBK_DEK_LEN],
                           const uint8_t nonce[IOSBK_NONCE_LEN],
                           const char *passcode, size_t passcode_len,
                           const char *device_id_hash,
                           iosbk_passcode_mode_t mode,
                           const char *key_id,
                           uint8_t out_ct[IOSBK_CT_LEN],
                           uint8_t out_tag[IOSBK_TAG_LEN])
{
    if (!dek || !nonce || !out_ct || !out_tag) return false;
    if (!iosbk_validate_device_hash(device_id_hash) || !iosbk_validate_key_id(key_id)) return false;
    if (!iosbk_validate_passcode(passcode, passcode_len, mode)) return false;

    uint8_t pt[IOSBK_CT_LEN];
    memset(pt, 0, sizeof(pt));
    pt[0] = (uint8_t)passcode_len;
    memcpy(pt + 1, passcode, passcode_len);

    char aad[180];
    int aad_len = build_aad(device_id_hash, mode, key_id, aad, sizeof(aad));
    if (aad_len < 0) {
        iosbk_zeroize(pt, sizeof(pt));
        return false;
    }

    bool ok = aes256_gcm_crypt(true, dek, nonce,
                               (const uint8_t *)aad, (size_t)aad_len,
                               pt, IOSBK_CT_LEN, out_ct, out_tag);
    iosbk_zeroize(pt, sizeof(pt));
    return ok;
}

bool iosbk_open_passcode64(const uint8_t dek[IOSBK_DEK_LEN],
                           const uint8_t nonce[IOSBK_NONCE_LEN],
                           const uint8_t ct[IOSBK_CT_LEN],
                           const uint8_t tag[IOSBK_TAG_LEN],
                           const char *device_id_hash,
                           iosbk_passcode_mode_t mode,
                           const char *key_id,
                           char out_passcode[64],
                           size_t *out_len)
{
    if (!dek || !nonce || !ct || !tag || !out_passcode || !out_len) return false;
    if (!iosbk_validate_device_hash(device_id_hash) || !iosbk_validate_key_id(key_id)) return false;

    char aad[180];
    int aad_len = build_aad(device_id_hash, mode, key_id, aad, sizeof(aad));
    if (aad_len < 0) return false;

    uint8_t pt[IOSBK_CT_LEN];
    uint8_t tag_copy[IOSBK_TAG_LEN];
    memcpy(tag_copy, tag, IOSBK_TAG_LEN);

    bool ok = aes256_gcm_crypt(false, dek, nonce,
                               (const uint8_t *)aad, (size_t)aad_len,
                               ct, IOSBK_CT_LEN, pt, tag_copy);
    iosbk_zeroize(tag_copy, sizeof(tag_copy));
    if (!ok) {
        iosbk_zeroize(pt, sizeof(pt));
        return false;
    }

    size_t n = pt[0];
    if (n < 4 || n > 63) {
        iosbk_zeroize(pt, sizeof(pt));
        return false;
    }

    /* Constant-time trailing zero padding verification. */
    uint8_t pad_or = 0;
    for (size_t i = n + 1; i < IOSBK_CT_LEN; i++) {
        pad_or |= pt[i];
    }
    if (pad_or != 0) {
        iosbk_zeroize(pt, sizeof(pt));
        return false;
    }

    if (!iosbk_validate_passcode((const char *)(pt + 1), n, mode)) {
        iosbk_zeroize(pt, sizeof(pt));
        return false;
    }

    memcpy(out_passcode, pt + 1, n);
    out_passcode[n] = '\0';
    *out_len = n;
    iosbk_zeroize(pt, sizeof(pt));
    return true;
}
