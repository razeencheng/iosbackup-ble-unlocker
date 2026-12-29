#include "tls_cert.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "mbedtls/build_info.h"
#include "mbedtls/pk.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crt.h"

#if MBEDTLS_VERSION_MAJOR >= 4
#include "psa/crypto.h"
#else
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#endif

#include "crypto_split.h"
#include "nvs_store.h"

static const char *TAG = "tls_cert";
static tls_cert_bundle_t s_bundle;

void tls_cert_invalidate_cache(void)
{
    iosbk_zeroize(&s_bundle, sizeof(s_bundle));
    s_bundle.loaded = false;
}

bool tls_cert_load_cached(void)
{
    size_t cl = sizeof(s_bundle.cert_pem);
    size_t kl = sizeof(s_bundle.key_pem);
    if (nvs_store_load_tls(s_bundle.cert_pem, &cl,
                           s_bundle.key_pem, &kl,
                           s_bundle.spki_sha256)) {
        s_bundle.cert_len = cl;
        s_bundle.key_len = kl;
        s_bundle.loaded = true;
        ESP_LOGI(TAG, "loaded cached ECDSA P-256 cert (spki=%s)", s_bundle.spki_sha256);
        return true;
    }
    s_bundle.loaded = false;
    s_bundle.spki_sha256[0] = '\0';
    return false;
}

static esp_err_t generate_ecdsa_p256_cert(tls_cert_bundle_t *out)
{
    memset(out, 0, sizeof(*out));
    mbedtls_pk_context pk;
    mbedtls_x509write_cert crt;
    mbedtls_pk_init(&pk);
    mbedtls_x509write_crt_init(&crt);

    int rc = -1;
    esp_err_t ret = ESP_FAIL;
    unsigned char spki_buf[160];
    uint8_t digest[32];
    memset(spki_buf, 0, sizeof(spki_buf));
    memset(digest, 0, sizeof(digest));

#if MBEDTLS_VERSION_MAJOR >= 4
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_SIGN_MESSAGE |
                                   PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    mbedtls_svc_key_id_t kid = MBEDTLS_SVC_KEY_ID_INIT;
    psa_status_t pst = psa_generate_key(&attr, &kid);
    psa_reset_key_attributes(&attr);
    if (pst != PSA_SUCCESS) {
        ESP_LOGE(TAG, "psa_generate_key P-256 failed: %d", (int)pst);
        goto cleanup;
    }

    rc = mbedtls_pk_copy_from_psa(kid, &pk);
    psa_destroy_key(kid);
    if (rc != 0) {
        ESP_LOGE(TAG, "mbedtls_pk_copy_from_psa failed: -0x%04x", (unsigned)(-rc));
        goto cleanup;
    }
#else
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);
    const char *pers = "iosbk_tls_p256";
    rc = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                               (const unsigned char *)pers, strlen(pers));
    if (rc == 0) rc = mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (rc == 0) rc = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk),
                                          mbedtls_ctr_drbg_random, &ctr_drbg);
    if (rc != 0) {
        ESP_LOGE(TAG, "ECDSA P-256 keygen failed: -0x%04x", (unsigned)(-rc));
        mbedtls_ctr_drbg_free(&ctr_drbg);
        mbedtls_entropy_free(&entropy);
        goto cleanup;
    }
#endif

    /* Compute canonical SPKI SHA-256: "sha256:" + StdBase64(SHA256(DER_SPKI)) */
    int spki_len = mbedtls_pk_write_pubkey_der(&pk, spki_buf, sizeof(spki_buf));
    if (spki_len <= 0) {
        ESP_LOGE(TAG, "pk_write_pubkey_der failed: %d", spki_len);
        goto cleanup_drbg;
    }
    const uint8_t *spki_der = spki_buf + sizeof(spki_buf) - spki_len;
    if (!iosbk_sha256(spki_der, (size_t)spki_len, digest)) {
        goto cleanup_drbg;
    }
    char b64[56];
    if (!iosbk_b64_encode(digest, 32, b64, sizeof(b64), NULL)) {
        goto cleanup_drbg;
    }
    snprintf(out->spki_sha256, sizeof(out->spki_sha256), "sha256:%s", b64);

    /* Export private key PEM */
    rc = mbedtls_pk_write_key_pem(&pk, (unsigned char *)out->key_pem, sizeof(out->key_pem));
    if (rc != 0) {
        ESP_LOGE(TAG, "pk_write_key_pem failed: -0x%04x", (unsigned)(-rc));
        goto cleanup_drbg;
    }
    out->key_len = strlen(out->key_pem) + 1;

    /* Build self-signed X.509 v3 certificate (wide validity 2025-2099 for NTP-free VLANs) */
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &pk);
    mbedtls_x509write_crt_set_issuer_key(&crt, &pk);

    rc = mbedtls_x509write_crt_set_subject_name(&crt, "CN=iosbackup-ble-unlocker");
    if (rc == 0) rc = mbedtls_x509write_crt_set_issuer_name(&crt, "CN=iosbackup-ble-unlocker");
    if (rc == 0) rc = mbedtls_x509write_crt_set_validity(&crt, "20250101000000", "20991231235959");

    uint8_t serial[8];
    esp_fill_random(serial, sizeof(serial));
    serial[0] &= 0x7F; /* positive ASN.1 integer */
    serial[0] |= 0x01;
    if (rc == 0) rc = mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial));
    if (rc == 0) rc = mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1);
    if (rc == 0) rc = mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE);

    if (rc != 0) {
        ESP_LOGE(TAG, "x509write_crt setup failed: -0x%04x", (unsigned)(-rc));
        goto cleanup_drbg;
    }

#if MBEDTLS_VERSION_MAJOR >= 4
    rc = mbedtls_x509write_crt_pem(&crt, (unsigned char *)out->cert_pem, sizeof(out->cert_pem));
#else
    rc = mbedtls_x509write_crt_pem(&crt, (unsigned char *)out->cert_pem, sizeof(out->cert_pem),
                                   mbedtls_ctr_drbg_random, &ctr_drbg);
#endif
    if (rc != 0) {
        ESP_LOGE(TAG, "x509write_crt_pem failed: -0x%04x", (unsigned)(-rc));
        goto cleanup_drbg;
    }
    out->cert_len = strlen(out->cert_pem) + 1;
    out->loaded = true;
    ret = ESP_OK;

cleanup_drbg:
    iosbk_zeroize(spki_buf, sizeof(spki_buf));
    iosbk_zeroize(digest, sizeof(digest));
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
#endif
cleanup:
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&pk);
    return ret;
}

esp_err_t tls_cert_ensure(bool force_regen, bool *out_regenerated, char out_spki[64])
{
    if (out_regenerated) *out_regenerated = false;

    if (!force_regen) {
        if (!s_bundle.loaded) {
            tls_cert_load_cached();
        }
        if (s_bundle.loaded) {
            if (out_spki) {
                strncpy(out_spki, s_bundle.spki_sha256, 63);
                out_spki[63] = '\0';
            }
            return ESP_OK;
        }
    }

    ESP_LOGI(TAG, "generating on-chip ECDSA P-256 certificate (force=%d)...", force_regen ? 1 : 0);
    tls_cert_bundle_t *next = calloc(1, sizeof(tls_cert_bundle_t));
    if (!next) {
        return ESP_ERR_NO_MEM;
    }
    esp_err_t err = generate_ecdsa_p256_cert(next);
    if (err != ESP_OK) {
        iosbk_zeroize(next, sizeof(*next));
        free(next);
        return err;
    }

    err = nvs_store_save_tls(next->cert_pem, next->cert_len,
                             next->key_pem, next->key_len,
                             next->spki_sha256);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "failed to persist TLS cert to NVS: %s", esp_err_to_name(err));
        iosbk_zeroize(next, sizeof(*next));
        free(next);
        return err;
    }

    s_bundle = *next;
    iosbk_zeroize(next, sizeof(*next));
    free(next);
    ESP_LOGI(TAG, "generated ECDSA P-256 cert (spki=%s, free_heap=%u)",
             s_bundle.spki_sha256, (unsigned)esp_get_free_heap_size());

    if (out_regenerated) *out_regenerated = true;
    if (out_spki) {
        strncpy(out_spki, s_bundle.spki_sha256, 63);
        out_spki[63] = '\0';
    }
    return ESP_OK;
}

const tls_cert_bundle_t *tls_cert_get(void)
{
    return s_bundle.loaded ? &s_bundle : NULL;
}

void tls_cert_get_spki(char out_spki[64])
{
    if (!out_spki) return;
    if (s_bundle.loaded) {
        strncpy(out_spki, s_bundle.spki_sha256, 63);
        out_spki[63] = '\0';
    } else {
        out_spki[0] = '\0';
    }
}
