#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "app_types.h"
#include "fuse_nvs.h"

esp_err_t nvs_store_init(void);
bool nvs_store_has_fault(void);
bool nvs_store_is_hmac_encrypted(void);
int nvs_store_efuse_hmac_block(void);
int nvs_store_efuse_free_blocks(void);

/*
 * Safe eFuse HMAC_UP initialization:
 *  1) First checks if HMAC_UP is already burnt (returns already_enabled=true even if RF is active).
 *  2) Otherwise requires confirm_burn==true and !rf_active, burns one unused key block using
 *     bootloader_random_enable(), erases & remounts encrypted NVS, and invalidates RAM TLS cache.
 */
esp_err_t nvs_store_init_hmac_efuse(bool confirm_burn, bool rf_active,
                                    bool *out_already_enabled, int *out_key_id);

typedef enum {
    NVS_LOAD_OK = 0,
    NVS_LOAD_NOT_FOUND = 1,
    NVS_LOAD_ERROR = 2,
} nvs_load_status_t;

/* Atomic single-blob provisioning persistence (strict legacy fallback only when prov2 is NOT_FOUND) */
nvs_load_status_t nvs_store_load_provision(prov_cfg_blob_t *out_cfg,
                                           prov_sec_blob_t *out_sec,
                                           char *out_wifi_pass,
                                           size_t wifi_pass_cap);
bool nvs_store_load_sec(prov_sec_blob_t *out);
bool nvs_store_load_hmac_secondary(uint8_t *out, size_t out_cap, size_t *out_len);

esp_err_t nvs_store_save_provision(const prov_cfg_blob_t *cfg,
                                   const prov_sec_blob_t *sec,
                                   const char *wifi_pass);

/* Atomic 52B fuse record with explicit load status (OK / NOT_FOUND / CORRUPT / IO_ERROR) */
fuse_load_status_t nvs_store_load_fuse(fuse_record_t *out, void *ctx);
bool nvs_store_commit_fuse(const fuse_record_t *rec, void *ctx);

/* Atomic single-blob TLS cert/key/SPKI persistence (strict legacy fallback only when tlsb2 is NOT_FOUND) */
bool nvs_store_load_tls(char *cert_pem, size_t *cert_len,
                        char *key_pem, size_t *key_len,
                        char spki_sha256[64]);
esp_err_t nvs_store_save_tls(const char *cert_pem, size_t cert_len,
                             const char *key_pem, size_t key_len,
                             const char *spki_sha256);

/* Factory wipe (erases NVS partition, preserves eFuse HMAC_UP for reuse, invalidates TLS cache) */
esp_err_t nvs_store_factory_wipe(void);
