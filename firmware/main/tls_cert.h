#pragma once

#include <stdbool.h>
#include <stddef.h>

#include "esp_err.h"

#define IOSBK_TLS_CERT_PEM_MAX  1536
#define IOSBK_TLS_KEY_PEM_MAX   512

typedef struct {
    char cert_pem[IOSBK_TLS_CERT_PEM_MAX];
    size_t cert_len;    /* includes trailing NUL */
    char key_pem[IOSBK_TLS_KEY_PEM_MAX];
    size_t key_len;     /* includes trailing NUL */
    char spki_sha256[64]; /* "sha256:<44-StdB64>" */
    bool loaded;
} tls_cert_bundle_t;

/* Load existing cert from NVS into RAM cache (does not generate). */
bool tls_cert_load_cached(void);

/* Invalidate & zeroize RAM TLS cache when NVS generation changes (e.g. eFuse reformat / wipe). */
void tls_cert_invalidate_cache(void);

/* Ensure an ECDSA P-256 self-signed cert exists in NVS (generates on-chip if missing or force_regen). */
esp_err_t tls_cert_ensure(bool force_regen, bool *out_regenerated, char out_spki[64]);

/* Get read-only pointer to cached TLS cert/key bundle for esp_https_server. */
const tls_cert_bundle_t *tls_cert_get(void);

/* Copy SPKI SHA-256 string ("sha256:...") or empty string if not generated yet. */
void tls_cert_get_spki(char out_spki[64]);
