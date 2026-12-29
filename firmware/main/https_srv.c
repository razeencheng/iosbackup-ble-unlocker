#include "https_srv.h"

#include <stdio.h>
#include <string.h>

#include "esp_https_server.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "sdkconfig.h"

#include "app_state.h"
#include "app_types.h"
#include "ble_hid.h"
#include "btn_led.h"
#include "crypto_split.h"
#include "fuse_nvs.h"
#include "json_lite.h"
#include "nvs_store.h"
#include "tls_cert.h"

static const char *TAG = "https_srv";
static httpd_handle_t s_server = NULL;
static SemaphoreHandle_t s_srv_mutex = NULL;

static void ensure_srv_mutex(void)
{
    if (s_srv_mutex == NULL) {
        s_srv_mutex = xSemaphoreCreateRecursiveMutex();
    }
}

#if defined(CONFIG_IDF_TARGET_ESP32S3)
#define RECEIVER_NAME "esp32s3-ble-hid"
#else
#define RECEIVER_NAME "esp32c3-ble-hid"
#endif

static esp_err_t send_json(httpd_req_t *req, const char *status, const char *body)
{
    httpd_resp_set_status(req, status);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, body, HTTPD_RESP_USE_STRLEN);
}

static bool get_hdr(httpd_req_t *req, const char *name, char *out, size_t out_cap)
{
    size_t len = httpd_req_get_hdr_value_len(req, name);
    if (len == 0 || len + 1 > out_cap) {
        out[0] = '\0';
        return false;
    }
    return httpd_req_get_hdr_value_str(req, name, out, out_cap) == ESP_OK;
}

static int read_body(httpd_req_t *req, uint8_t *buf, size_t cap)
{
    if (req->content_len <= 0) return 0;
    if ((size_t)req->content_len >= cap) return -1;
    size_t total = 0;
    while (total < (size_t)req->content_len) {
        int r = httpd_req_recv(req, (char *)buf + total, (size_t)req->content_len - total);
        if (r <= 0) return -1;
        total += (size_t)r;
    }
    buf[total] = '\0';
    return (int)total;
}

static bool verify_request_hmac(httpd_req_t *req, const uint8_t *body, size_t body_len,
                                const prov_sec_blob_t *sec,
                                const uint8_t *hmac_sec, size_t hmac_sec_len)
{
    char proto[16], msg_id[136], ts[32], sig[192];
    if (!get_hdr(req, "X-IOSBK-Protocol-Version", proto, sizeof(proto)) || strcmp(proto, "1") != 0) {
        return false;
    }
    if (!get_hdr(req, "webhook-id", msg_id, sizeof(msg_id)) ||
        !get_hdr(req, "webhook-timestamp", ts, sizeof(ts)) ||
        !get_hdr(req, "webhook-signature", sig, sizeof(sig))) {
        return false;
    }
    return iosbk_verify_webhook_sig(msg_id, ts, body, body_len, sig,
                                    sec->hmac_primary, sec->hmac_primary_len,
                                    hmac_sec, hmac_sec_len);
}

/* --- GET /v1/status (Read-Only Probe, NEVER requires X-IOSBK-Auth-Share) --- */
static esp_err_t handle_status(httpd_req_t *req)
{
    prov_cfg_blob_t cfg;
    prov_sec_blob_t sec;
    uint8_t hsec[IOSBK_HMAC_MAX_LEN];
    size_t hsec_len = 0;
    bool has_cfg = app_get_cfg_snapshot(&cfg);
    bool has_sec = app_get_sec_snapshot(&sec, hsec, &hsec_len);

    if (!has_cfg || !has_sec) {
        iosbk_zeroize(&sec, sizeof(sec));
        iosbk_zeroize(hsec, sizeof(hsec));
        return send_json(req, "404 Not Found", "{\"error_code\":\"device_not_provisioned\"}");
    }

    bool sig_ok = verify_request_hmac(req, (const uint8_t *)"", 0, &sec, hsec, hsec_len);
    iosbk_zeroize(&sec, sizeof(sec));
    iosbk_zeroize(hsec, sizeof(hsec));
    if (!sig_ok) {
        return send_json(req, "401 Unauthorized", "{\"error_code\":\"invalid_signature\"}");
    }

    ble_hid_status_t bst;
    ble_hid_get_status(&bst);
    fuse_state_t *fs = app_get_fuse_state();
    uint8_t fcnt = fuse_state_count(fs);
    bool flck = fuse_state_is_locked(fs);

    char out[768];
    snprintf(out, sizeof(out),
             "{\"protocol_version\":1,\"receiver\":\"%s\",\"firmware_version\":\"%s\","
             "\"replay_mode\":\"challenge\",\"ble_bonded\":%s,\"ble_connected\":%s,"
             "\"ble_encrypted\":%s,\"nvs_hmac_encrypted\":%s,"
             "\"devices\":[{\"device_id_hash\":\"%s\",\"key_id\":\"%s\","
             "\"passcode_mode\":\"%s\",\"fuse_count\":%u,\"fuse_max\":%u,\"fuse_locked\":%s}]}",
             RECEIVER_NAME, app_fw_version(),
             bst.bonded ? "true" : "false",
             bst.connected ? "true" : "false",
             (bst.connected && bst.encrypted && bst.authenticated) ? "true" : "false",
             nvs_store_is_hmac_encrypted() ? "true" : "false",
             cfg.device_id_hash, cfg.key_id,
             iosbk_passcode_mode_str((iosbk_passcode_mode_t)cfg.passcode_mode),
             (unsigned)fcnt, (unsigned)IOSBK_FUSE_MAX,
             flck ? "true" : "false");

    ESP_LOGI(TAG, "GET /v1/status ok (free_heap=%u min_heap=%u)",
             (unsigned)esp_get_free_heap_size(),
             (unsigned)esp_get_minimum_free_heap_size());
    return send_json(req, "200 OK", out);
}

/* --- POST /v1/auth/challenge (HMAC-authenticated, 4-slot RAM monotonic 15s TTL) --- */
static esp_err_t handle_challenge(httpd_req_t *req)
{
    uint8_t body[512];
    int blen = read_body(req, body, sizeof(body));
    if (blen < 0) {
        return send_json(req, "400 Bad Request", "{\"error_code\":\"invalid_payload\"}");
    }

    prov_cfg_blob_t cfg;
    prov_sec_blob_t sec;
    uint8_t hsec[IOSBK_HMAC_MAX_LEN];
    size_t hsec_len = 0;
    if (!app_get_cfg_snapshot(&cfg) || !app_get_sec_snapshot(&sec, hsec, &hsec_len)) {
        iosbk_zeroize(&sec, sizeof(sec));
        iosbk_zeroize(hsec, sizeof(hsec));
        return send_json(req, "404 Not Found", "{\"error_code\":\"device_not_provisioned\"}");
    }

    bool sig_ok = verify_request_hmac(req, body, (size_t)blen, &sec, hsec, hsec_len);
    iosbk_zeroize(&sec, sizeof(sec));
    iosbk_zeroize(hsec, sizeof(hsec));
    if (!sig_ok) {
        return send_json(req, "401 Unauthorized", "{\"error_code\":\"invalid_signature\"}");
    }

    char dev_hash[80];
    if (!json_get_string((const char *)body, (size_t)blen, "device_id_hash", dev_hash, sizeof(dev_hash))) {
        return send_json(req, "400 Bad Request", "{\"error_code\":\"invalid_payload\"}");
    }
    if (strcmp(dev_hash, cfg.device_id_hash) != 0) {
        return send_json(req, "403 Forbidden", "{\"error_code\":\"device_mismatch\"}");
    }

    uint8_t rand16[IOSBK_CHALLENGE_RAW_LEN];
    esp_fill_random(rand16, sizeof(rand16));
    char b64[32];
    bool issued = false;
    if (app_lock_state(1000)) {
        issued = challenge_store_issue(app_get_challenge_store(), rand16, esp_timer_get_time(), b64);
        app_unlock_state();
    }
    iosbk_zeroize(rand16, sizeof(rand16));
    if (!issued) {
        return send_json(req, "500 Internal Server Error", "{\"error_code\":\"challenge_issue_failed\"}");
    }

    char out[128];
    snprintf(out, sizeof(out), "{\"challenge\":\"%s\",\"expires_in_sec\":15}", b64);
    return send_json(req, "200 OK", out);
}

/* --- BLE ops adapter for unlock_core_execute --- */
static bool hw_wait_ble_ready(void *ctx)
{
    (void)ctx;
    return ble_hid_wait_ready(5000);
}

static bool hw_type_passcode(const char *passcode, size_t len,
                             iosbk_passcode_mode_t mode,
                             uint16_t wake_settle_ms, void *ctx)
{
    (void)ctx;
    return ble_hid_type_passcode(passcode, len, mode, wake_settle_ms);
}

/* --- POST /v1/auth/unlock (Strict 8-Step Execution) --- */
static esp_err_t handle_unlock(httpd_req_t *req)
{
    uint8_t body[1024];
    int blen = read_body(req, body, sizeof(body));
    if (blen <= 0) {
        return send_json(req, "400 Bad Request", "{\"error_code\":\"invalid_payload\"}");
    }

    char proto[16], msg_id[136], ts[32], sig[192], share_hdr[96];
    if (!get_hdr(req, "X-IOSBK-Protocol-Version", proto, sizeof(proto)) || strcmp(proto, "1") != 0) {
        return send_json(req, "400 Bad Request", "{\"error_code\":\"invalid_payload\"}");
    }
    get_hdr(req, "webhook-id", msg_id, sizeof(msg_id));
    get_hdr(req, "webhook-timestamp", ts, sizeof(ts));
    get_hdr(req, "webhook-signature", sig, sizeof(sig));
    get_hdr(req, "X-IOSBK-Auth-Share", share_hdr, sizeof(share_hdr));

    if (!app_try_lock_op()) {
        iosbk_zeroize(share_hdr, sizeof(share_hdr));
        return send_json(req, "409 Conflict", "{\"error_code\":\"busy\"}");
    }

    prov_cfg_blob_t cfg;
    prov_sec_blob_t sec;
    uint8_t hsec[IOSBK_HMAC_MAX_LEN];
    size_t hsec_len = 0;
    bool has_cfg = app_get_cfg_snapshot(&cfg);
    bool has_sec = app_get_sec_snapshot(&sec, hsec, &hsec_len);

    unlock_ble_ops_t ble_ops = {
        .wait_ble_ready = hw_wait_ble_ready,
        .type_passcode = hw_type_passcode,
        .ctx = NULL,
    };
    unlock_http_req_t ureq = {
        .msg_id = msg_id,
        .ts_str = ts,
        .sig_header = sig,
        .share_header = share_hdr,
        .raw_body = body,
        .raw_body_len = (size_t)blen,
        .now_us = esp_timer_get_time(),
    };
    unlock_http_resp_t uresp;
    memset(&uresp, 0, sizeof(uresp));
    unlock_result_t res = UNLOCK_RES_NOT_PROVISIONED;

    if (has_cfg && has_sec) {
        res = unlock_core_execute(&cfg, &sec, hsec, hsec_len,
                                  app_get_fuse_state(),
                                  app_get_challenge_store(),
                                  &ble_ops, &ureq, &uresp);
    }

    iosbk_zeroize(&sec, sizeof(sec));
    iosbk_zeroize(hsec, sizeof(hsec));
    iosbk_zeroize(share_hdr, sizeof(share_hdr));
    app_unlock_op();

    app_sync_led_state();

    ESP_LOGI(TAG, "POST /v1/auth/unlock res=%d fuse=%u/%u locked=%d free_heap=%u",
             (int)res, (unsigned)uresp.fuse_count, (unsigned)IOSBK_FUSE_MAX,
             uresp.fuse_locked ? 1 : 0, (unsigned)esp_get_free_heap_size());

    char out[256];
    char esc_job[96];
    json_escape_string(uresp.job_id, esc_job, sizeof(esc_job));
    switch (res) {
    case UNLOCK_RES_OK:
        snprintf(out, sizeof(out),
                 "{\"status\":\"accepted\",\"job_id\":\"%s\",\"keystrokes_sent\":true,"
                 "\"fuse_count\":%u,\"fuse_max\":%u,\"confirm_window_sec\":30}",
                 esc_job, (unsigned)uresp.fuse_count, (unsigned)IOSBK_FUSE_MAX);
        return send_json(req, "200 OK", out);
    case UNLOCK_RES_FUSE_LOCKED:
        snprintf(out, sizeof(out),
                 "{\"error_code\":\"fuse_locked\",\"fuse_count\":%u,\"fuse_max\":%u,\"fuse_locked\":true}",
                 (unsigned)uresp.fuse_count, (unsigned)IOSBK_FUSE_MAX);
        return send_json(req, "423 Locked", out);
    case UNLOCK_RES_INVALID_SIGNATURE:
        return send_json(req, "401 Unauthorized", "{\"error_code\":\"invalid_signature\"}");
    case UNLOCK_RES_CHALLENGE_EXPIRED:
        return send_json(req, "401 Unauthorized", "{\"error_code\":\"challenge_expired\"}");
    case UNLOCK_RES_DEVICE_MISMATCH:
        return send_json(req, "403 Forbidden", "{\"error_code\":\"device_mismatch\"}");
    case UNLOCK_RES_SHARE_MISMATCH:
        return send_json(req, "403 Forbidden", "{\"error_code\":\"share_mismatch\"}");
    case UNLOCK_RES_NOT_PROVISIONED:
        return send_json(req, "404 Not Found", "{\"error_code\":\"device_not_provisioned\"}");
    case UNLOCK_RES_KEY_NOT_FOUND:
        return send_json(req, "404 Not Found", "{\"error_code\":\"key_id_not_found\"}");
    case UNLOCK_RES_ALREADY_PROCESSED:
        return send_json(req, "409 Conflict", "{\"error_code\":\"already_processed\"}");
    case UNLOCK_RES_BLE_NOT_READY:
        return send_json(req, "502 Bad Gateway", "{\"error_code\":\"ble_not_ready\"}");
    case UNLOCK_RES_BLE_LOST_MID_TYPING:
        return send_json(req, "502 Bad Gateway", "{\"error_code\":\"ble_link_lost_mid_typing\"}");
    case UNLOCK_RES_NVS_COMMIT_FAILED:
        return send_json(req, "500 Internal Server Error", "{\"error_code\":\"nvs_commit_failed\"}");
    default:
        return send_json(req, "400 Bad Request", "{\"error_code\":\"invalid_payload\"}");
    }
}

/* --- POST /v1/auth/confirmed (Clears fuse_count=0 ONLY if NOT latched) --- */
static esp_err_t handle_confirmed(httpd_req_t *req)
{
    uint8_t body[768];
    int blen = read_body(req, body, sizeof(body));
    if (blen <= 0) {
        return send_json(req, "400 Bad Request", "{\"error_code\":\"invalid_payload\"}");
    }

    prov_cfg_blob_t cfg;
    prov_sec_blob_t sec;
    uint8_t hsec[IOSBK_HMAC_MAX_LEN];
    size_t hsec_len = 0;
    if (!app_get_cfg_snapshot(&cfg) || !app_get_sec_snapshot(&sec, hsec, &hsec_len)) {
        iosbk_zeroize(&sec, sizeof(sec));
        iosbk_zeroize(hsec, sizeof(hsec));
        return send_json(req, "404 Not Found", "{\"error_code\":\"device_not_provisioned\"}");
    }

    bool sig_ok = verify_request_hmac(req, body, (size_t)blen, &sec, hsec, hsec_len);
    iosbk_zeroize(&sec, sizeof(sec));
    iosbk_zeroize(hsec, sizeof(hsec));
    if (!sig_ok) {
        return send_json(req, "401 Unauthorized", "{\"error_code\":\"invalid_signature\"}");
    }

    char challenge[48], event[32], dev_hash[80], job_id[64];
    if (!json_get_string((const char *)body, (size_t)blen, "challenge", challenge, sizeof(challenge))) {
        return send_json(req, "401 Unauthorized", "{\"error_code\":\"challenge_expired\"}");
    }
    bool ch_ok = false;
    if (app_lock_state(1000)) {
        ch_ok = challenge_store_consume(app_get_challenge_store(), challenge, esp_timer_get_time());
        app_unlock_state();
    }
    if (!ch_ok) {
        return send_json(req, "401 Unauthorized", "{\"error_code\":\"challenge_expired\"}");
    }

    int64_t proto_ver = 0;
    if (!json_get_string((const char *)body, (size_t)blen, "event", event, sizeof(event)) ||
        strcmp(event, "auth.confirmed") != 0 ||
        !json_get_int((const char *)body, (size_t)blen, "protocol_version", &proto_ver) ||
        proto_ver != IOSBK_PROTOCOL_VERSION ||
        !json_get_string((const char *)body, (size_t)blen, "device_id_hash", dev_hash, sizeof(dev_hash))) {
        return send_json(req, "400 Bad Request", "{\"error_code\":\"invalid_payload\"}");
    }
    if (strcmp(dev_hash, cfg.device_id_hash) != 0) {
        return send_json(req, "403 Forbidden", "{\"error_code\":\"device_mismatch\"}");
    }
    if (!json_get_string((const char *)body, (size_t)blen, "job_id", job_id, sizeof(job_id))) {
        job_id[0] = '\0';
    }

    bool ok = false;
    uint8_t fcnt = 0;
    bool flck = false;
    if (!app_lock_op(2000)) {
        return send_json(req, "409 Conflict", "{\"error_code\":\"busy\"}");
    }
    fuse_state_t *fs = app_get_fuse_state();
    ok = fuse_state_confirm(fs, job_id);
    fcnt = fuse_state_count(fs);
    flck = fuse_state_is_locked(fs);
    app_unlock_op();
    app_sync_led_state();
    if (!ok) {
        return send_json(req, "500 Internal Server Error", "{\"error_code\":\"nvs_commit_failed\"}");
    }

    char out[128];
    snprintf(out, sizeof(out),
             "{\"status\":\"confirmed\",\"fuse_count\":%u,\"fuse_locked\":%s}",
             (unsigned)fcnt, flck ? "true" : "false");
    ESP_LOGI(TAG, "POST /v1/auth/confirmed -> fuse=%u locked=%d", (unsigned)fcnt, flck ? 1 : 0);
    return send_json(req, "200 OK", out);
}

/* --- POST /v1/auth/aborted (Advisory only, NEVER resets or decrements fuse_count) --- */
static esp_err_t handle_aborted(httpd_req_t *req)
{
    uint8_t body[768];
    int blen = read_body(req, body, sizeof(body));
    if (blen <= 0) {
        return send_json(req, "400 Bad Request", "{\"error_code\":\"invalid_payload\"}");
    }

    prov_cfg_blob_t cfg;
    prov_sec_blob_t sec;
    uint8_t hsec[IOSBK_HMAC_MAX_LEN];
    size_t hsec_len = 0;
    if (!app_get_cfg_snapshot(&cfg) || !app_get_sec_snapshot(&sec, hsec, &hsec_len)) {
        iosbk_zeroize(&sec, sizeof(sec));
        iosbk_zeroize(hsec, sizeof(hsec));
        return send_json(req, "404 Not Found", "{\"error_code\":\"device_not_provisioned\"}");
    }

    bool sig_ok = verify_request_hmac(req, body, (size_t)blen, &sec, hsec, hsec_len);
    iosbk_zeroize(&sec, sizeof(sec));
    iosbk_zeroize(hsec, sizeof(hsec));
    if (!sig_ok) {
        return send_json(req, "401 Unauthorized", "{\"error_code\":\"invalid_signature\"}");
    }

    char challenge[48], event[32], dev_hash[80];
    if (!json_get_string((const char *)body, (size_t)blen, "challenge", challenge, sizeof(challenge))) {
        return send_json(req, "401 Unauthorized", "{\"error_code\":\"challenge_expired\"}");
    }
    bool ch_ok = false;
    if (app_lock_state(1000)) {
        ch_ok = challenge_store_consume(app_get_challenge_store(), challenge, esp_timer_get_time());
        app_unlock_state();
    }
    if (!ch_ok) {
        return send_json(req, "401 Unauthorized", "{\"error_code\":\"challenge_expired\"}");
    }

    int64_t proto_ver = 0;
    if (!json_get_string((const char *)body, (size_t)blen, "event", event, sizeof(event)) ||
        strcmp(event, "auth.aborted") != 0 ||
        !json_get_int((const char *)body, (size_t)blen, "protocol_version", &proto_ver) ||
        proto_ver != IOSBK_PROTOCOL_VERSION ||
        !json_get_string((const char *)body, (size_t)blen, "device_id_hash", dev_hash, sizeof(dev_hash))) {
        return send_json(req, "400 Bad Request", "{\"error_code\":\"invalid_payload\"}");
    }
    if (strcmp(dev_hash, cfg.device_id_hash) != 0) {
        return send_json(req, "403 Forbidden", "{\"error_code\":\"device_mismatch\"}");
    }

    fuse_state_t *fs = app_get_fuse_state();
    uint8_t fcnt = fuse_state_count(fs);
    bool flck = fuse_state_is_locked(fs);

    char out[128];
    snprintf(out, sizeof(out),
             "{\"status\":\"aborted\",\"fuse_count\":%u,\"fuse_locked\":%s}",
             (unsigned)fcnt, flck ? "true" : "false");
    ESP_LOGW(TAG, "POST /v1/auth/aborted -> fuse remains %u locked=%d", (unsigned)fcnt, flck ? 1 : 0);
    return send_json(req, "200 OK", out);
}

esp_err_t https_srv_start(void)
{
    ensure_srv_mutex();
    if (!s_srv_mutex || xSemaphoreTakeRecursive(s_srv_mutex, pdMS_TO_TICKS(5000)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }
    if (s_server != NULL) {
        xSemaphoreGiveRecursive(s_srv_mutex);
        return ESP_OK;
    }

    const tls_cert_bundle_t *bundle = tls_cert_get();
    if (!bundle) {
        char spki[64];
        esp_err_t cerr = tls_cert_ensure(false, NULL, spki);
        if (cerr != ESP_OK) {
            xSemaphoreGiveRecursive(s_srv_mutex);
            return cerr;
        }
        bundle = tls_cert_get();
        if (!bundle) {
            xSemaphoreGiveRecursive(s_srv_mutex);
            return ESP_FAIL;
        }
    }

    httpd_ssl_config_t conf = HTTPD_SSL_CONFIG_DEFAULT();
    conf.port_secure = IOSBK_HTTPS_PORT;
    conf.servercert = (const uint8_t *)bundle->cert_pem;
    conf.servercert_len = bundle->cert_len;
    conf.prvtkey_pem = (const uint8_t *)bundle->key_pem;
    conf.prvtkey_len = bundle->key_len;
    /* Keep peak TLS memory minimal on ESP32-C3 (400KB SRAM): 1 concurrent socket. */
    conf.httpd.max_open_sockets = 1;
    conf.httpd.max_uri_handlers = 6;
    conf.httpd.stack_size = 10240;
    conf.httpd.lru_purge_enable = true;
    conf.httpd.recv_wait_timeout = 5;
    conf.httpd.send_wait_timeout = 5;

    esp_err_t err = httpd_ssl_start(&s_server, &conf);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "httpd_ssl_start(:%d) failed: %s", IOSBK_HTTPS_PORT, esp_err_to_name(err));
        s_server = NULL;
        xSemaphoreGiveRecursive(s_srv_mutex);
        return err;
    }

    static const httpd_uri_t u_status = { .uri = "/v1/status", .method = HTTP_GET, .handler = handle_status };
    static const httpd_uri_t u_chal   = { .uri = "/v1/auth/challenge", .method = HTTP_POST, .handler = handle_challenge };
    static const httpd_uri_t u_unlock = { .uri = "/v1/auth/unlock", .method = HTTP_POST, .handler = handle_unlock };
    static const httpd_uri_t u_conf   = { .uri = "/v1/auth/confirmed", .method = HTTP_POST, .handler = handle_confirmed };
    static const httpd_uri_t u_abort  = { .uri = "/v1/auth/aborted", .method = HTTP_POST, .handler = handle_aborted };

    esp_err_t rerr = httpd_register_uri_handler(s_server, &u_status);
    if (rerr == ESP_OK) rerr = httpd_register_uri_handler(s_server, &u_chal);
    if (rerr == ESP_OK) rerr = httpd_register_uri_handler(s_server, &u_unlock);
    if (rerr == ESP_OK) rerr = httpd_register_uri_handler(s_server, &u_conf);
    if (rerr == ESP_OK) rerr = httpd_register_uri_handler(s_server, &u_abort);
    if (rerr != ESP_OK) {
        ESP_LOGE(TAG, "httpd_register_uri_handler failed: %s", esp_err_to_name(rerr));
        httpd_ssl_stop(s_server);
        s_server = NULL;
        xSemaphoreGiveRecursive(s_srv_mutex);
        return rerr;
    }

    ESP_LOGI(TAG, "HTTPS server listening on :%d (spki=%s, free_heap=%u)",
             IOSBK_HTTPS_PORT, bundle->spki_sha256, (unsigned)esp_get_free_heap_size());
    xSemaphoreGiveRecursive(s_srv_mutex);
    return ESP_OK;
}

esp_err_t https_srv_stop(void)
{
    ensure_srv_mutex();
    if (!s_srv_mutex || xSemaphoreTakeRecursive(s_srv_mutex, pdMS_TO_TICKS(5000)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }
    if (s_server == NULL) {
        xSemaphoreGiveRecursive(s_srv_mutex);
        return ESP_OK;
    }
    esp_err_t err = httpd_ssl_stop(s_server);
    s_server = NULL;
    ESP_LOGI(TAG, "HTTPS server stopped");
    xSemaphoreGiveRecursive(s_srv_mutex);
    return err;
}

esp_err_t https_srv_reload(void)
{
    ensure_srv_mutex();
    if (!s_srv_mutex || xSemaphoreTakeRecursive(s_srv_mutex, pdMS_TO_TICKS(5000)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }
    if (s_server == NULL) {
        xSemaphoreGiveRecursive(s_srv_mutex);
        return ESP_OK;
    }
    esp_err_t serr = https_srv_stop();
    esp_err_t err = (serr == ESP_OK) ? https_srv_start() : serr;
    xSemaphoreGiveRecursive(s_srv_mutex);
    return err;
}

bool https_srv_is_running(void)
{
    return s_server != NULL;
}
