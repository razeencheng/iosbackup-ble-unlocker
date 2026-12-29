#include "nvs_store.h"

#include <stdlib.h>
#include <string.h>

#include "bootloader_random.h"
#include "esp_efuse.h"
#include "esp_efuse_chip.h"
#include "esp_idf_version.h"
#include "esp_log.h"
#include "esp_random.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "nvs_sec_provider.h"

#include "crypto_split.h"
#include "tls_cert.h"

static const char *TAG = "nvs_store";
static const char *NVS_NS = "iosbk";

static bool s_hmac_encrypted = false;
static bool s_nvs_fault = false;
static int s_hmac_key_id = -1;
static nvs_sec_scheme_t *s_sec_scheme = NULL;

/* Single atomic CRC32-sealed blob for provisioning state (no multi-key tear on power loss) */
typedef struct __attribute__((packed)) {
    uint32_t        magic;
    uint16_t        version;
    uint16_t        reserved;
    prov_cfg_blob_t cfg;
    prov_sec_blob_t sec;
    char            wifi_pass[IOSBK_WIFI_PASS_MAX + 1];
    uint8_t         pad[3];
    uint32_t        crc32;
} prov_bundle_v2_t;

/* Single atomic CRC32-sealed blob for TLS certificate + private key + SPKI */
typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t cert_len;
    uint16_t key_len;
    uint16_t reserved;
    char     cert_pem[IOSBK_TLS_CERT_PEM_MAX];
    char     key_pem[IOSBK_TLS_KEY_PEM_MAX];
    char     spki_sha256[64];
    uint32_t crc32;
} tls_blob_v2_t;

static esp_err_t mount_nvs_with_hmac_block(esp_efuse_block_t blk, bool erase_first)
{
    int key_id = (int)(blk - EFUSE_BLK_KEY0);
    if (key_id < 0 || key_id >= HMAC_KEY_MAX) {
        return ESP_ERR_INVALID_ARG;
    }

    if (s_sec_scheme != NULL) {
        nvs_sec_provider_deregister(s_sec_scheme);
        s_sec_scheme = NULL;
    }

    nvs_sec_config_hmac_t hcfg = {
        .hmac_key_id = (hmac_key_id_t)key_id,
    };
    esp_err_t err = nvs_sec_provider_register_hmac(&hcfg, &s_sec_scheme);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs_sec_provider_register_hmac failed: %s", esp_err_to_name(err));
        return err;
    }

    nvs_sec_cfg_t sec_cfg;
    memset(&sec_cfg, 0, sizeof(sec_cfg));
    err = nvs_flash_read_security_cfg_v2(s_sec_scheme, &sec_cfg);
    if (err != ESP_OK) {
        iosbk_zeroize(&sec_cfg, sizeof(sec_cfg));
        ESP_LOGE(TAG, "nvs_flash_read_security_cfg_v2 failed: %s", esp_err_to_name(err));
        return err;
    }

    if (erase_first) {
        /* Invalidate RAM TLS cache whenever NVS is reformatted into a new generation. */
        tls_cert_invalidate_cache();
        nvs_flash_deinit();
        err = nvs_flash_erase();
        if (err != ESP_OK) {
            iosbk_zeroize(&sec_cfg, sizeof(sec_cfg));
            return err;
        }
    }

    err = nvs_flash_secure_init(&sec_cfg);
    iosbk_zeroize(&sec_cfg, sizeof(sec_cfg));

    if (err == ESP_OK) {
        s_hmac_encrypted = true;
        s_hmac_key_id = key_id;
        s_nvs_fault = false;
        ESP_LOGI(TAG, "mounted HMAC-encrypted NVS using eFuse KEY%d", key_id);
    } else {
        /* NEVER silently erase encrypted NVS on fault; enter safe maintenance fault state. */
        s_hmac_encrypted = false;
        s_hmac_key_id = key_id;
        s_nvs_fault = true;
        ESP_LOGE(TAG, "encrypted NVS mount fault (%s): refusing silent erase; hold BOOT >=10s to factory wipe",
                 esp_err_to_name(err));
    }
    return err;
}

esp_err_t nvs_store_init(void)
{
    esp_efuse_block_t blk = EFUSE_BLK_KEY0;
    if (esp_efuse_find_purpose(ESP_EFUSE_KEY_PURPOSE_HMAC_UP, &blk)) {
        return mount_nvs_with_hmac_block(blk, false);
    }

    /* No HMAC_UP eFuse burned yet: deregister auto-registered HMAC scheme and mount unencrypted NVS
     * via nvs_flash_init_partition() so eFuse is NEVER auto-burned without explicit user confirmation. */
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 5, 0)
    nvs_flash_deregister_security_scheme();
#endif
    s_hmac_encrypted = false;
    s_hmac_key_id = -1;
    esp_err_t err = nvs_flash_init_partition(NVS_DEFAULT_PART_NAME);
    if (err != ESP_OK) {
        /* Do not silently wipe NVS on unexpected corruption/version errors. */
        s_nvs_fault = true;
        ESP_LOGE(TAG, "unencrypted NVS mount fault (%s): refusing silent erase; hold BOOT >=10s to factory wipe",
                 esp_err_to_name(err));
        return err;
    }
    s_nvs_fault = false;
    ESP_LOGW(TAG, "mounted unencrypted NVS (no eFuse HMAC_UP key burned yet)");
    return ESP_OK;
}

bool nvs_store_has_fault(void)
{
    return s_nvs_fault;
}

bool nvs_store_is_hmac_encrypted(void)
{
    return s_hmac_encrypted;
}

int nvs_store_efuse_hmac_block(void)
{
    return s_hmac_key_id;
}

int nvs_store_efuse_free_blocks(void)
{
    int free_cnt = 0;
    for (esp_efuse_block_t b = EFUSE_BLK_KEY0; b < EFUSE_BLK_KEY_MAX; b++) {
        if (esp_efuse_key_block_unused(b)) {
            free_cnt++;
        }
    }
    return free_cnt;
}

esp_err_t nvs_store_init_hmac_efuse(bool confirm_burn, bool rf_active,
                                    bool *out_already_enabled, int *out_key_id)
{
    if (out_already_enabled) *out_already_enabled = false;
    if (out_key_id) *out_key_id = -1;

    /* Always check existing HMAC_UP eFuse FIRST (safe during re-provisioning with RF active). */
    esp_efuse_block_t blk = EFUSE_BLK_KEY0;
    if (esp_efuse_find_purpose(ESP_EFUSE_KEY_PURPOSE_HMAC_UP, &blk)) {
        int kid = (int)(blk - EFUSE_BLK_KEY0);
        if (s_hmac_encrypted && !s_nvs_fault) {
            if (out_already_enabled) *out_already_enabled = true;
            if (out_key_id) *out_key_id = kid;
            return ESP_OK;
        }
        /* Never erase an existing encrypted NVS partition automatically; try non-destructive remount only. */
        esp_err_t err = mount_nvs_with_hmac_block(blk, false);
        if (err == ESP_OK) {
            if (out_already_enabled) *out_already_enabled = true;
            if (out_key_id) *out_key_id = kid;
        }
        return err;
    }

    if (s_nvs_fault) {
        ESP_LOGE(TAG, "NVS mount fault active; refusing eFuse burn until explicit factory wipe");
        return ESP_ERR_INVALID_STATE;
    }

    if (!confirm_burn) {
        return ESP_ERR_INVALID_ARG;
    }
    if (rf_active) {
        ESP_LOGE(TAG, "refusing to burn eFuse HMAC_UP while RF is active");
        return ESP_ERR_INVALID_STATE;
    }

    esp_efuse_block_t unused = esp_efuse_find_unused_key_block();
    if (unused == EFUSE_BLK_KEY_MAX) {
        ESP_LOGE(TAG, "no unused eFuse key blocks available");
        return ESP_ERR_NO_MEM;
    }

    uint8_t key[32];
    bootloader_random_enable();
    esp_fill_random(key, sizeof(key));
    esp_err_t err = esp_efuse_write_key(unused, ESP_EFUSE_KEY_PURPOSE_HMAC_UP, key, sizeof(key));
    iosbk_zeroize(key, sizeof(key));
    bootloader_random_disable();

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_efuse_write_key failed: %s", esp_err_to_name(err));
        return err;
    }

    err = mount_nvs_with_hmac_block(unused, true);
    if (err == ESP_OK && out_key_id) {
        *out_key_id = (int)(unused - EFUSE_BLK_KEY0);
    }
    return err;
}

static esp_err_t read_blob_exact_handle(nvs_handle_t h, const char *key,
                                        void *out, size_t expected_len)
{
    size_t len = expected_len;
    esp_err_t err = nvs_get_blob(h, key, out, &len);
    if (err != ESP_OK) return err;
    return (len == expected_len) ? ESP_OK : ESP_ERR_INVALID_SIZE;
}

nvs_load_status_t nvs_store_load_provision(prov_cfg_blob_t *out_cfg,
                                           prov_sec_blob_t *out_sec,
                                           char *out_wifi_pass,
                                           size_t wifi_pass_cap)
{
    if (s_nvs_fault) return NVS_LOAD_ERROR;

    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READONLY, &h);
    if (err == ESP_ERR_NVS_NOT_FOUND) return NVS_LOAD_NOT_FOUND;
    if (err != ESP_OK) return NVS_LOAD_ERROR;

    prov_bundle_v2_t *b = calloc(1, sizeof(prov_bundle_v2_t));
    if (!b) {
        nvs_close(h);
        return NVS_LOAD_ERROR;
    }

    esp_err_t v2_err = read_blob_exact_handle(h, "prov2", b, sizeof(*b));
    if (v2_err == ESP_OK) {
        uint32_t crc = iosbk_crc32((const uint8_t *)b, sizeof(*b) - sizeof(b->crc32));
        bool valid = (b->magic == IOSBK_PROV_BLOB_MAGIC &&
                      b->version == 2 &&
                      b->crc32 == crc &&
                      b->cfg.magic == IOSBK_CFG_MAGIC &&
                      b->sec.magic == IOSBK_SEC_MAGIC &&
                      iosbk_validate_ble_passkey(b->sec.ble_passkey));
        if (valid) {
            b->wifi_pass[IOSBK_WIFI_PASS_MAX] = '\0';
            if (out_cfg) *out_cfg = b->cfg;
            if (out_sec) *out_sec = b->sec;
            if (out_wifi_pass && wifi_pass_cap > 0) {
                strncpy(out_wifi_pass, b->wifi_pass, wifi_pass_cap - 1);
                out_wifi_pass[wifi_pass_cap - 1] = '\0';
            }
        }
        iosbk_zeroize(b, sizeof(*b));
        free(b);
        nvs_close(h);
        return valid ? NVS_LOAD_OK : NVS_LOAD_ERROR;
    }

    iosbk_zeroize(b, sizeof(*b));
    free(b);

    /* Never mix v2 and legacy records: fall back to legacy ONLY when prov2 is absent. */
    if (v2_err != ESP_ERR_NVS_NOT_FOUND) {
        nvs_close(h);
        return NVS_LOAD_ERROR;
    }

    prov_cfg_blob_t lcfg;
    prov_sec_blob_t lsec;
    char lpass[IOSBK_WIFI_PASS_MAX + 1];
    memset(&lcfg, 0, sizeof(lcfg));
    memset(&lsec, 0, sizeof(lsec));
    memset(lpass, 0, sizeof(lpass));

    esp_err_t e_cfg = read_blob_exact_handle(h, "cfg", &lcfg, sizeof(lcfg));
    if (e_cfg == ESP_ERR_NVS_NOT_FOUND) {
        nvs_close(h);
        return NVS_LOAD_NOT_FOUND;
    }
    if (e_cfg != ESP_OK || lcfg.magic != IOSBK_CFG_MAGIC ||
        lcfg.crc32 != iosbk_crc32((const uint8_t *)&lcfg, sizeof(lcfg) - sizeof(lcfg.crc32))) {
        nvs_close(h);
        return NVS_LOAD_ERROR;
    }

    esp_err_t e_sec = read_blob_exact_handle(h, "sec", &lsec, sizeof(lsec));
    if (e_sec != ESP_OK || lsec.magic != IOSBK_SEC_MAGIC ||
        lsec.crc32 != iosbk_crc32((const uint8_t *)&lsec, sizeof(lsec) - sizeof(lsec.crc32)) ||
        !iosbk_validate_ble_passkey(lsec.ble_passkey)) {
        iosbk_zeroize(&lsec, sizeof(lsec));
        nvs_close(h);
        return NVS_LOAD_ERROR;
    }

    size_t plen = sizeof(lpass);
    esp_err_t e_psk = nvs_get_str(h, "wpsk", lpass, &plen);
    nvs_close(h);
    if (e_psk != ESP_OK && e_psk != ESP_ERR_NVS_NOT_FOUND) {
        iosbk_zeroize(&lsec, sizeof(lsec));
        iosbk_zeroize(lpass, sizeof(lpass));
        return NVS_LOAD_ERROR;
    }

    if (out_cfg) *out_cfg = lcfg;
    if (out_sec) *out_sec = lsec;
    if (out_wifi_pass && wifi_pass_cap > 0) {
        strncpy(out_wifi_pass, lpass, wifi_pass_cap - 1);
        out_wifi_pass[wifi_pass_cap - 1] = '\0';
    }
    iosbk_zeroize(&lsec, sizeof(lsec));
    iosbk_zeroize(lpass, sizeof(lpass));
    return NVS_LOAD_OK;
}

bool nvs_store_load_sec(prov_sec_blob_t *out)
{
    if (!out) return false;
    return nvs_store_load_provision(NULL, out, NULL, 0) == NVS_LOAD_OK;
}

bool nvs_store_load_hmac_secondary(uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!out || !out_len || s_nvs_fault) return false;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        *out_len = 0;
        return false;
    }
    size_t len = out_cap;
    esp_err_t err = nvs_get_blob(h, "hsec", out, &len);
    nvs_close(h);
    if (err == ESP_OK && len >= IOSBK_HMAC_MIN_LEN && len <= IOSBK_HMAC_MAX_LEN) {
        *out_len = len;
        return true;
    }
    iosbk_zeroize(out, out_cap);
    *out_len = 0;
    return false;
}

esp_err_t nvs_store_save_provision(const prov_cfg_blob_t *cfg,
                                   const prov_sec_blob_t *sec,
                                   const char *wifi_pass)
{
    if (!cfg || !sec) return ESP_ERR_INVALID_ARG;
    if (s_nvs_fault) return ESP_ERR_INVALID_STATE;

    prov_bundle_v2_t *b = calloc(1, sizeof(prov_bundle_v2_t));
    if (!b) return ESP_ERR_NO_MEM;

    b->magic = IOSBK_PROV_BLOB_MAGIC;
    b->version = 2;
    b->cfg = *cfg;
    b->cfg.magic = IOSBK_CFG_MAGIC;
    b->cfg.version = 1;
    b->cfg.flags |= 1U;
    b->cfg.crc32 = iosbk_crc32((const uint8_t *)&b->cfg, sizeof(b->cfg) - sizeof(b->cfg.crc32));

    b->sec = *sec;
    b->sec.magic = IOSBK_SEC_MAGIC;
    b->sec.crc32 = iosbk_crc32((const uint8_t *)&b->sec, sizeof(b->sec) - sizeof(b->sec.crc32));

    if (wifi_pass) {
        strncpy(b->wifi_pass, wifi_pass, IOSBK_WIFI_PASS_MAX);
        b->wifi_pass[IOSBK_WIFI_PASS_MAX] = '\0';
    }
    b->crc32 = iosbk_crc32((const uint8_t *)b, sizeof(*b) - sizeof(b->crc32));

    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        /* Single atomic NVS key write + commit */
        err = nvs_set_blob(h, "prov2", b, sizeof(*b));
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }

    iosbk_zeroize(b, sizeof(*b));
    free(b);
    return err;
}

fuse_load_status_t nvs_store_load_fuse(fuse_record_t *out, void *ctx)
{
    (void)ctx;
    if (!out) return FUSE_LOAD_IO_ERROR;
    if (s_nvs_fault) return FUSE_LOAD_IO_ERROR;

    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READONLY, &h);
    if (err == ESP_ERR_NVS_NOT_FOUND) return FUSE_LOAD_NOT_FOUND;
    if (err != ESP_OK) return FUSE_LOAD_IO_ERROR;

    size_t len = sizeof(*out);
    err = nvs_get_blob(h, "fuse", out, &len);
    nvs_close(h);

    if (err == ESP_ERR_NVS_NOT_FOUND) return FUSE_LOAD_NOT_FOUND;
    if (err != ESP_OK) return FUSE_LOAD_IO_ERROR;
    if (len != sizeof(*out)) return FUSE_LOAD_CORRUPT;
    return FUSE_LOAD_OK;
}

bool nvs_store_commit_fuse(const fuse_record_t *rec, void *ctx)
{
    (void)ctx;
    if (!rec || s_nvs_fault) return false;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_blob(h, "fuse", rec, sizeof(*rec));
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err == ESP_OK;
}

bool nvs_store_load_tls(char *cert_pem, size_t *cert_len,
                        char *key_pem, size_t *key_len,
                        char spki_sha256[64])
{
    if (!cert_pem || !cert_len || !key_pem || !key_len || !spki_sha256 || s_nvs_fault) {
        return false;
    }

    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return false;

    /* Try atomic single-blob TLS bundle first; only fall back to legacy if tlsb2 is absent. */
    tls_blob_v2_t *tb = calloc(1, sizeof(tls_blob_v2_t));
    if (!tb) {
        nvs_close(h);
        return false;
    }
    esp_err_t v2_err = read_blob_exact_handle(h, "tlsb2", tb, sizeof(*tb));
    if (v2_err == ESP_OK) {
        bool valid = (tb->magic == IOSBK_TLS_BLOB_MAGIC &&
                      tb->version == 2 &&
                      tb->cert_len > 0 && tb->cert_len <= *cert_len &&
                      tb->cert_len <= sizeof(tb->cert_pem) &&
                      tb->key_len > 0 && tb->key_len <= *key_len &&
                      tb->key_len <= sizeof(tb->key_pem) &&
                      tb->crc32 == iosbk_crc32((const uint8_t *)tb, sizeof(*tb) - sizeof(tb->crc32)));
        if (valid) {
            memcpy(cert_pem, tb->cert_pem, tb->cert_len);
            memcpy(key_pem, tb->key_pem, tb->key_len);
            memcpy(spki_sha256, tb->spki_sha256, 64);
            spki_sha256[63] = '\0';
            *cert_len = tb->cert_len;
            *key_len = tb->key_len;
        }
        iosbk_zeroize(tb, sizeof(*tb));
        free(tb);
        nvs_close(h);
        return valid;
    }
    iosbk_zeroize(tb, sizeof(*tb));
    free(tb);

    if (v2_err != ESP_ERR_NVS_NOT_FOUND) {
        nvs_close(h);
        return false;
    }

    /* Legacy fallback (tcert + tkey + tspki) */
    size_t cl = *cert_len;
    size_t kl = *key_len;
    size_t sl = 64;
    esp_err_t e1 = nvs_get_str(h, "tcert", cert_pem, &cl);
    esp_err_t e2 = nvs_get_str(h, "tkey", key_pem, &kl);
    esp_err_t e3 = nvs_get_str(h, "tspki", spki_sha256, &sl);
    nvs_close(h);
    if (e1 == ESP_OK && e2 == ESP_OK && e3 == ESP_OK) {
        *cert_len = cl;
        *key_len = kl;
        return true;
    }
    iosbk_zeroize(key_pem, *key_len);
    return false;
}

esp_err_t nvs_store_save_tls(const char *cert_pem, size_t cert_len,
                             const char *key_pem, size_t key_len,
                             const char *spki_sha256)
{
    if (!cert_pem || !key_pem || !spki_sha256 || s_nvs_fault) return ESP_ERR_INVALID_ARG;
    if (cert_len == 0 || cert_len > IOSBK_TLS_CERT_PEM_MAX ||
        key_len == 0 || key_len > IOSBK_TLS_KEY_PEM_MAX) {
        return ESP_ERR_INVALID_SIZE;
    }

    tls_blob_v2_t *tb = calloc(1, sizeof(tls_blob_v2_t));
    if (!tb) return ESP_ERR_NO_MEM;

    tb->magic = IOSBK_TLS_BLOB_MAGIC;
    tb->version = 2;
    tb->cert_len = (uint16_t)cert_len;
    tb->key_len = (uint16_t)key_len;
    memcpy(tb->cert_pem, cert_pem, cert_len);
    memcpy(tb->key_pem, key_pem, key_len);
    strncpy(tb->spki_sha256, spki_sha256, 63);
    tb->spki_sha256[63] = '\0';
    tb->crc32 = iosbk_crc32((const uint8_t *)tb, sizeof(*tb) - sizeof(tb->crc32));

    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        /* Single atomic NVS key write + commit */
        err = nvs_set_blob(h, "tlsb2", tb, sizeof(*tb));
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }

    iosbk_zeroize(tb, sizeof(*tb));
    free(tb);
    return err;
}

esp_err_t nvs_store_factory_wipe(void)
{
    tls_cert_invalidate_cache();
    nvs_flash_deinit();
    esp_err_t err = nvs_flash_erase();
    if (err != ESP_OK) return err;
    s_nvs_fault = false;
    return nvs_store_init();
}
