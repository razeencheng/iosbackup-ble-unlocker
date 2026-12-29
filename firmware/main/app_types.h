#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IOSBK_PROTOCOL_VERSION     1
#define IOSBK_FUSE_MAX             2
#define IOSBK_HTTPS_PORT           8443

#define IOSBK_SHARE_LEN            32
#define IOSBK_SALT_LEN             32
#define IOSBK_NONCE_LEN            12
#define IOSBK_CT_LEN               64
#define IOSBK_TAG_LEN              16
#define IOSBK_DEK_LEN              32
#define IOSBK_HMAC_MIN_LEN         24
#define IOSBK_HMAC_MAX_LEN         64
#define IOSBK_CHALLENGE_RAW_LEN    16
#define IOSBK_CHALLENGE_B64_LEN    24

#define IOSBK_DEVICE_HASH_LEN      71   /* "sha256:" + 64 lower hex */
#define IOSBK_KEY_ID_MAX           32
#define IOSBK_JOB_ID_MAX           39
#define IOSBK_WIFI_SSID_MAX        32
#define IOSBK_WIFI_PASS_MAX        64
#define IOSBK_BLE_NAME_MAX         29   /* 31B legacy scan-rsp max minus 2B AD header */
#define IOSBK_BLE_PASSKEY_LEN      6

#define IOSBK_CHALLENGE_SLOTS      4
#define IOSBK_CHALLENGE_TTL_US     (15LL * 1000LL * 1000LL)
#define IOSBK_SERIAL_GATE_SEC      120
#define IOSBK_WAKE_SETTLE_DEF_MS   350
#define IOSBK_KEY_PRESS_MS         35
#define IOSBK_KEY_GAP_MS           65

#define IOSBK_CFG_MAGIC            0x494F5343U /* "IOSC" */
#define IOSBK_SEC_MAGIC            0x494F5353U /* "IOSS" */
#define IOSBK_FUSE_MAGIC           0x46555345U /* "FUSE" */
#define IOSBK_PROV_BLOB_MAGIC      0x494F5350U /* "IOSP" */
#define IOSBK_TLS_BLOB_MAGIC       0x494F5354U /* "IOST" */

typedef enum {
    IOSBK_MODE_NUMERIC_4      = 0,
    IOSBK_MODE_NUMERIC_6      = 1,
    IOSBK_MODE_NUMERIC_CUSTOM = 2,
    IOSBK_MODE_ALPHANUMERIC   = 3,
} iosbk_passcode_mode_t;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t wake_settle_ms;
    uint8_t  passcode_mode;
    int8_t   led_gpio;
    uint8_t  led_active_low;
    uint8_t  flags;              /* bit 0 = provisioned */
    char     wifi_ssid[33];
    char     device_id_hash[72];
    char     key_id[33];
    char     ble_name[32];
    uint8_t  reserved[86];
    uint32_t crc32;
} prov_cfg_blob_t;

_Static_assert(sizeof(prov_cfg_blob_t) == 272, "prov_cfg_blob_t must be 272 bytes");

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t  share_a[IOSBK_SHARE_LEN];
    uint8_t  salt[IOSBK_SALT_LEN];
    uint8_t  nonce[IOSBK_NONCE_LEN];
    uint8_t  ciphertext[IOSBK_CT_LEN];
    uint8_t  tag[IOSBK_TAG_LEN];
    uint8_t  hmac_primary[32];
    uint8_t  hmac_primary_len;
    char     ble_passkey[IOSBK_BLE_PASSKEY_LEN];
    uint8_t  reserved[21];
    uint32_t crc32;
} prov_sec_blob_t;

_Static_assert(sizeof(prov_sec_blob_t) == 224, "prov_sec_blob_t must be 224 bytes");

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t  fail_count;
    uint8_t  latched;
    uint16_t reserved;
    char     pending_job_id[40];
    uint32_t crc32;
} fuse_record_t;

_Static_assert(sizeof(fuse_record_t) == 52, "fuse_record_t must be 52 bytes");

static inline const char *iosbk_passcode_mode_str(iosbk_passcode_mode_t m)
{
    switch (m) {
    case IOSBK_MODE_NUMERIC_4:      return "numeric_4";
    case IOSBK_MODE_NUMERIC_6:      return "numeric_6";
    case IOSBK_MODE_NUMERIC_CUSTOM: return "numeric_custom";
    case IOSBK_MODE_ALPHANUMERIC:   return "alphanumeric";
    default:                        return "unknown";
    }
}

static inline bool iosbk_passcode_mode_parse(const char *s, iosbk_passcode_mode_t *out)
{
    if (!s || !out) return false;
    if (s[0] == 'n' && s[1] == 'u') {
        if (__builtin_strcmp(s, "numeric_4") == 0) { *out = IOSBK_MODE_NUMERIC_4; return true; }
        if (__builtin_strcmp(s, "numeric_6") == 0) { *out = IOSBK_MODE_NUMERIC_6; return true; }
        if (__builtin_strcmp(s, "numeric_custom") == 0) { *out = IOSBK_MODE_NUMERIC_CUSTOM; return true; }
    } else if (__builtin_strcmp(s, "alphanumeric") == 0) {
        *out = IOSBK_MODE_ALPHANUMERIC;
        return true;
    }
    return false;
}
