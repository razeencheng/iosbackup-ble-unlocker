#include "serial_prov.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "driver/uart.h"
#include "driver/usb_serial_jtag.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#include "app_state.h"
#include "app_types.h"
#include "ble_hid.h"
#include "crypto_split.h"
#include "fuse_nvs.h"
#include "https_srv.h"
#include "json_lite.h"
#include "nvs_store.h"
#include "tls_cert.h"

static const char *TAG = "serial_prov";

#if defined(CONFIG_IDF_TARGET_ESP32S3)
#define CHIP_NAME     "esp32s3"
#define RECEIVER_NAME "esp32s3-ble-hid"
#else
#define CHIP_NAME     "esp32c3"
#define RECEIVER_NAME "esp32c3-ble-hid"
#endif

static SemaphoreHandle_t s_tx_mutex = NULL;
static bool s_jtag_ready = false;
static bool s_uart_ready = false;

static void write_line_locked(const char *line, size_t len)
{
    if (s_jtag_ready && usb_serial_jtag_is_connected()) {
        size_t off = 0;
        while (off < len) {
            size_t chunk = len - off;
            if (chunk > 64) chunk = 64;
            int w = usb_serial_jtag_write_bytes(line + off, chunk, pdMS_TO_TICKS(50));
            if (w <= 0) break;
            off += (size_t)w;
        }
    }
    if (s_uart_ready) {
        (void)uart_write_bytes(UART_NUM_0, line, len);
    }
}

/*
 * Mutex-protected ESP_LOG hook so diagnostic logs can NEVER split an NDJSON frame mid-line.
 */
static int locked_log_vprintf(const char *fmt, va_list args)
{
    char buf[256];
    int n = vsnprintf(buf, sizeof(buf), fmt, args);
    if (n <= 0) return n;
    size_t len = (size_t)n;
    if (len >= sizeof(buf)) len = sizeof(buf) - 1;

    if (s_tx_mutex && xSemaphoreTake(s_tx_mutex, pdMS_TO_TICKS(50)) == pdTRUE) {
        write_line_locked(buf, len);
        xSemaphoreGive(s_tx_mutex);
    }
    return n;
}

static void send_ndjson(const char *json_line)
{
    if (!s_tx_mutex || !json_line) return;
    size_t len = strlen(json_line);
    if (xSemaphoreTake(s_tx_mutex, pdMS_TO_TICKS(200)) == pdTRUE) {
        write_line_locked("\n", 1);
        write_line_locked(json_line, len);
        write_line_locked("\n", 1);
        xSemaphoreGive(s_tx_mutex);
    }
}

static void reply_ok(const char *id, const char *data_json)
{
    static char out[1152];
    char esc_id[64];
    json_escape_string(id ? id : "", esc_id, sizeof(esc_id));
    snprintf(out, sizeof(out),
             "{\"proto\":\"iosbk-prov-v1\",\"id\":\"%s\",\"ok\":true,\"data\":%s}",
             esc_id, data_json ? data_json : "{}");
    send_ndjson(out);
}

static void reply_err(const char *id, const char *code, const char *msg)
{
    char out[384];
    char esc_id[64], esc_msg[192];
    json_escape_string(id ? id : "", esc_id, sizeof(esc_id));
    json_escape_string(msg ? msg : "", esc_msg, sizeof(esc_msg));
    snprintf(out, sizeof(out),
             "{\"proto\":\"iosbk-prov-v1\",\"id\":\"%s\",\"ok\":false,\"error\":\"%s\",\"message\":\"%s\"}",
             esc_id, code, esc_msg);
    send_ndjson(out);
}

void serial_prov_emit_wifi_state(bool connected, const char *ip, bool https_ready)
{
    char out[256];
    snprintf(out, sizeof(out),
             "{\"proto\":\"iosbk-prov-v1\",\"event\":\"wifi.state\",\"data\":"
             "{\"connected\":%s,\"ip\":\"%s\",\"https_ready\":%s,\"port\":%d}}",
             connected ? "true" : "false",
             ip ? ip : "",
             https_ready ? "true" : "false",
             IOSBK_HTTPS_PORT);
    send_ndjson(out);
}

void serial_prov_emit_ble_advertising(const char *mode, const char *ble_name, uint32_t timeout_sec)
{
    char out[256], esc_name[64];
    json_escape_string(ble_name ? ble_name : "", esc_name, sizeof(esc_name));
    snprintf(out, sizeof(out),
             "{\"proto\":\"iosbk-prov-v1\",\"event\":\"ble.advertising\",\"data\":"
             "{\"mode\":\"%s\",\"ble_name\":\"%s\",\"timeout_sec\":%u}}",
             mode ? mode : "pairing", esc_name, (unsigned)timeout_sec);
    send_ndjson(out);
}

void serial_prov_emit_ble_bonded(bool bonded, bool connected, bool encrypted,
                                 bool authenticated, bool hid_subscribed)
{
    char out[256];
    snprintf(out, sizeof(out),
             "{\"proto\":\"iosbk-prov-v1\",\"event\":\"ble.bonded\",\"data\":"
             "{\"bonded\":%s,\"connected\":%s,\"encrypted\":%s,"
             "\"authenticated\":%s,\"hid_subscribed\":%s}}",
             bonded ? "true" : "false",
             connected ? "true" : "false",
             encrypted ? "true" : "false",
             authenticated ? "true" : "false",
             hid_subscribed ? "true" : "false");
    send_ndjson(out);
}

void serial_prov_emit_ble_pair_timeout(void)
{
    send_ndjson("{\"proto\":\"iosbk-prov-v1\",\"event\":\"ble.pair_timeout\",\"data\":{\"bonded\":false}}");
}

/* allow_session_gate=true ONLY for Step 3 ble.pair_window right after provision.apply. */
static bool check_write_gate(const char *id, bool allow_session_gate)
{
    int64_t now = esp_timer_get_time();
    bool prov = app_is_provisioned();
    bool allowed = false;
    if (app_lock_state(500)) {
        serial_gate_t *g = app_get_serial_gate();
        allowed = allow_session_gate
                      ? serial_gate_is_session_open(g, prov, now)
                      : serial_gate_is_open(g, prov, now);
        app_unlock_state();
    }
    if (!allowed) {
        reply_err(id, "serial_gate_closed",
                  "Hold physical BOOT button for 2.5-5.9s (until LED blinks 4Hz) to open 120s serial write window");
        return false;
    }
    return true;
}

static void handle_sys_hello(const char *id)
{
    prov_cfg_blob_t cfg;
    bool prov = app_get_cfg_snapshot(&cfg);
    ble_hid_status_t bst;
    ble_hid_get_status(&bst);
    char spki[64], ip[16], esc_ble[64];
    tls_cert_get_spki(spki);
    app_get_ip_str(ip);
    json_escape_string(prov ? cfg.ble_name : "", esc_ble, sizeof(esc_ble));

    int64_t now = esp_timer_get_time();
    bool phys_gate_open = false;
    bool pair_gate_open = false;
    uint32_t gate_rem = 0;
    if (app_lock_state(500)) {
        serial_gate_t *g = app_get_serial_gate();
        phys_gate_open = serial_gate_is_open(g, prov, now);
        pair_gate_open = serial_gate_is_session_open(g, prov, now);
        gate_rem = prov ? serial_gate_physical_remaining_sec(g, now) : 0;
        app_unlock_state();
    }

    fuse_state_t *fs = app_get_fuse_state();

    static char data[1024];
    snprintf(data, sizeof(data),
             "{\"chip\":\"%s\",\"receiver\":\"%s\",\"firmware_version\":\"%s\","
             "\"free_heap\":%u,\"min_free_heap\":%u,\"provisioned\":%s,"
             "\"nvs_hmac_encrypted\":%s,\"nvs_fault\":%s,\"efuse_hmac_block\":%d,\"efuse_free_blocks\":%d,"
             "\"serial_gate_open\":%s,\"pair_gate_open\":%s,\"serial_gate_remaining_sec\":%u,"
             "\"spki_sha256\":\"%s\",\"wifi_connected\":%s,\"ip\":\"%s\",\"https_ready\":%s,"
             "\"ble_bonded\":%s,\"ble_connected\":%s,\"ble_encrypted\":%s,\"hid_subscribed\":%s,"
             "\"fuse_count\":%u,\"fuse_max\":%u,\"fuse_locked\":%s,"
             "\"device_id_hash\":\"%s\",\"key_id\":\"%s\",\"passcode_mode\":\"%s\",\"ble_name\":\"%s\"}",
             CHIP_NAME, RECEIVER_NAME, app_fw_version(),
             (unsigned)esp_get_free_heap_size(),
             (unsigned)esp_get_minimum_free_heap_size(),
             prov ? "true" : "false",
             nvs_store_is_hmac_encrypted() ? "true" : "false",
             nvs_store_has_fault() ? "true" : "false",
             nvs_store_efuse_hmac_block(),
             nvs_store_efuse_free_blocks(),
             phys_gate_open ? "true" : "false",
             pair_gate_open ? "true" : "false",
             (unsigned)gate_rem,
             spki,
             app_is_wifi_connected() ? "true" : "false",
             ip,
             app_is_https_ready() ? "true" : "false",
             bst.bonded ? "true" : "false",
             bst.connected ? "true" : "false",
             (bst.connected && bst.encrypted && bst.authenticated) ? "true" : "false",
             bst.hid_subscribed ? "true" : "false",
             (unsigned)fuse_state_count(fs),
             (unsigned)IOSBK_FUSE_MAX,
             fuse_state_is_locked(fs) ? "true" : "false",
             prov ? cfg.device_id_hash : "",
             prov ? cfg.key_id : "",
             prov ? iosbk_passcode_mode_str((iosbk_passcode_mode_t)cfg.passcode_mode) : "",
             esc_ble);
    reply_ok(id, data);
}

static void handle_sec_init_nvs_hmac(const char *id, const char *params, size_t plen)
{
    if (!check_write_gate(id, false)) return;
    bool confirm = false;
    json_get_bool(params, plen, "confirm_burn", &confirm);

    bool already = false;
    int key_id = -1;
    esp_err_t err = nvs_store_init_hmac_efuse(confirm, app_is_rf_active(), &already, &key_id);
    if (err == ESP_ERR_INVALID_ARG) {
        reply_err(id, "confirm_required", "confirm_burn:true is required to burn eFuse HMAC_UP");
        return;
    }
    if (nvs_store_has_fault()) {
        reply_err(id, "nvs_fault", "NVS storage mount fault; hold BOOT >=10s or run sys.factory_wipe to recover");
        return;
    }
    if (err == ESP_ERR_INVALID_STATE) {
        reply_err(id, "rf_active", "RF must be inactive before first eFuse burn; factory wipe first");
        return;
    }
    if (err == ESP_ERR_NO_MEM) {
        reply_err(id, "efuse_no_free_block", "No unused eFuse key blocks available");
        return;
    }
    if (err != ESP_OK) {
        reply_err(id, "efuse_failed", esp_err_to_name(err));
        return;
    }

    char data[160];
    snprintf(data, sizeof(data),
             "{\"already_enabled\":%s,\"efuse_block\":%d,\"nvs_hmac_encrypted\":true}",
             already ? "true" : "false", key_id);
    reply_ok(id, data);
}

static void handle_tls_ensure_cert(const char *id, const char *params, size_t plen)
{
    if (!check_write_gate(id, false)) return;
    bool force_regen = false;
    json_get_bool(params, plen, "force_regen", &force_regen);

    bool regen = false;
    char spki[64];
    esp_err_t err = tls_cert_ensure(force_regen, &regen, spki);
    if (err != ESP_OK) {
        reply_err(id, "tls_cert_failed", esp_err_to_name(err));
        return;
    }
    if (regen && https_srv_is_running()) {
        esp_err_t rerr = https_srv_reload();
        if (rerr != ESP_OK) {
            app_sync_led_state();
            reply_err(id, "https_reload_failed", esp_err_to_name(rerr));
            return;
        }
    }

    char data[160];
    snprintf(data, sizeof(data),
             "{\"spki_sha256\":\"%s\",\"regenerated\":%s}",
             spki, regen ? "true" : "false");
    reply_ok(id, data);
}

static void handle_provision_apply(const char *id, const char *params, size_t plen)
{
    if (nvs_store_has_fault()) {
        reply_err(id, "nvs_fault", "NVS storage mount fault; hold BOOT >=10s or run sys.factory_wipe first");
        return;
    }
    if (!check_write_gate(id, false)) return;

    prov_cfg_blob_t cfg;
    prov_sec_blob_t sec;
    char wifi_pass[IOSBK_WIFI_PASS_MAX + 1];
    char mode_str[24];
    char share_a_b64[64], salt_b64[64], nonce_b64[32], ct_b64[128], tag_b64[40], whsec[128];
    char ble_pin[16];

    memset(&cfg, 0, sizeof(cfg));
    memset(&sec, 0, sizeof(sec));
    memset(wifi_pass, 0, sizeof(wifi_pass));
    memset(share_a_b64, 0, sizeof(share_a_b64));
    memset(whsec, 0, sizeof(whsec));
    memset(ble_pin, 0, sizeof(ble_pin));

    cfg.led_gpio = -1;
    cfg.led_active_low = 0xFF;
    cfg.wake_settle_ms = IOSBK_WAKE_SETTLE_DEF_MS;

    bool ok =
        json_get_string(params, plen, "wifi_ssid", cfg.wifi_ssid, sizeof(cfg.wifi_ssid)) &&
        cfg.wifi_ssid[0] != '\0' &&
        strlen(cfg.wifi_ssid) <= IOSBK_WIFI_SSID_MAX &&
        json_get_string(params, plen, "device_id_hash", cfg.device_id_hash, sizeof(cfg.device_id_hash)) &&
        iosbk_validate_device_hash(cfg.device_id_hash) &&
        json_get_string(params, plen, "key_id", cfg.key_id, sizeof(cfg.key_id)) &&
        iosbk_validate_key_id(cfg.key_id) &&
        json_get_string(params, plen, "passcode_mode", mode_str, sizeof(mode_str)) &&
        json_get_string(params, plen, "share_a_b64", share_a_b64, sizeof(share_a_b64)) &&
        json_get_string(params, plen, "salt_b64", salt_b64, sizeof(salt_b64)) &&
        json_get_string(params, plen, "nonce_b64", nonce_b64, sizeof(nonce_b64)) &&
        json_get_string(params, plen, "ciphertext_b64", ct_b64, sizeof(ct_b64)) &&
        json_get_string(params, plen, "tag_b64", tag_b64, sizeof(tag_b64)) &&
        json_get_string(params, plen, "hmac_secret", whsec, sizeof(whsec)) &&
        json_get_string(params, plen, "ble_name", cfg.ble_name, sizeof(cfg.ble_name)) &&
        cfg.ble_name[0] != '\0' &&
        strlen(cfg.ble_name) <= IOSBK_BLE_NAME_MAX &&
        json_get_string(params, plen, "ble_passkey", ble_pin, sizeof(ble_pin)) &&
        iosbk_validate_ble_passkey(ble_pin);

    /* wifi_pass may be empty for open networks; if present in JSON, reject invalid/overlong values. */
    if (strstr(params, "\"wifi_pass\"") != NULL) {
        if (!json_get_string(params, plen, "wifi_pass", wifi_pass, sizeof(wifi_pass))) {
            ok = false;
        }
    }

    int64_t opt_int = 0;
    if (json_get_int(params, plen, "wake_settle_ms", &opt_int) && opt_int >= 50 && opt_int <= 2000) {
        cfg.wake_settle_ms = (uint16_t)opt_int;
    }
    if (json_get_int(params, plen, "led_gpio", &opt_int) && opt_int >= -1 && opt_int <= 48) {
        cfg.led_gpio = (int8_t)opt_int;
    }

    iosbk_passcode_mode_t mode;
    if (!ok || !iosbk_passcode_mode_parse(mode_str, &mode)) {
        reply_err(id, "invalid_params", "Missing or invalid provisioning parameters");
        goto cleanup;
    }
    cfg.passcode_mode = (uint8_t)mode;

    size_t l_sa = 0, l_salt = 0, l_nonce = 0, l_ct = 0, l_tag = 0, l_hmac = 0;
    bool dec_ok =
        iosbk_b64_decode_strict(share_a_b64, strlen(share_a_b64), sec.share_a, sizeof(sec.share_a), &l_sa) &&
        l_sa == IOSBK_SHARE_LEN && !iosbk_is_all_zero(sec.share_a, IOSBK_SHARE_LEN) &&
        iosbk_b64_decode_strict(salt_b64, strlen(salt_b64), sec.salt, sizeof(sec.salt), &l_salt) &&
        l_salt == IOSBK_SALT_LEN &&
        iosbk_b64_decode_strict(nonce_b64, strlen(nonce_b64), sec.nonce, sizeof(sec.nonce), &l_nonce) &&
        l_nonce == IOSBK_NONCE_LEN &&
        iosbk_b64_decode_strict(ct_b64, strlen(ct_b64), sec.ciphertext, sizeof(sec.ciphertext), &l_ct) &&
        l_ct == IOSBK_CT_LEN &&
        iosbk_b64_decode_strict(tag_b64, strlen(tag_b64), sec.tag, sizeof(sec.tag), &l_tag) &&
        l_tag == IOSBK_TAG_LEN &&
        iosbk_parse_whsec(whsec, sec.hmac_primary, sizeof(sec.hmac_primary), &l_hmac) &&
        l_hmac >= IOSBK_HMAC_MIN_LEN && l_hmac <= 32;

    if (!dec_ok) {
        reply_err(id, "invalid_crypto_material", "Invalid Base64 length or format for split-knowledge fields");
        goto cleanup;
    }
    sec.hmac_primary_len = (uint8_t)l_hmac;
    memcpy(sec.ble_passkey, ble_pin, IOSBK_BLE_PASSKEY_LEN);

    /* Ensure TLS cert exists before launching async Wi-Fi / HTTPS */
    char spki[64];
    esp_err_t cerr = tls_cert_ensure(false, NULL, spki);
    if (cerr != ESP_OK) {
        reply_err(id, "tls_cert_failed", esp_err_to_name(cerr));
        goto cleanup;
    }

    esp_err_t err = app_apply_provision_async(&cfg, &sec, wifi_pass);
    if (err != ESP_OK) {
        reply_err(id, "provision_failed", esp_err_to_name(err));
        goto cleanup;
    }

    char data[192];
    snprintf(data, sizeof(data),
             "{\"committed\":true,\"wifi_connecting\":true,\"spki_sha256\":\"%s\"}",
             spki);
    reply_ok(id, data);

cleanup:
    iosbk_zeroize(&sec, sizeof(sec));
    iosbk_zeroize(wifi_pass, sizeof(wifi_pass));
    iosbk_zeroize(share_a_b64, sizeof(share_a_b64));
    iosbk_zeroize(whsec, sizeof(whsec));
    iosbk_zeroize(ble_pin, sizeof(ble_pin));
}

static void handle_ble_pair_window(const char *id, const char *params, size_t plen)
{
    /* ble.pair_window accepts the post-provision.apply session gate OR physical BOOT gate. */
    if (!check_write_gate(id, true)) return;
    int64_t dur = 60;
    if (json_get_int(params, plen, "duration_sec", &dur)) {
        if (dur < 60) dur = 60;
        if (dur > 120) dur = 120;
    }
    esp_err_t err = app_start_ble_pair_window((uint32_t)dur);
    if (err != ESP_OK) {
        reply_err(id, "ble_not_ready", esp_err_to_name(err));
        return;
    }
    char data[96];
    snprintf(data, sizeof(data), "{\"pairing\":true,\"duration_sec\":%u}", (unsigned)dur);
    reply_ok(id, data);
}

static void handle_fuse_reset(const char *id)
{
    /* Strictly requires physical BOOT button 120s window on provisioned devices (NEVER session gate). */
    if (!check_write_gate(id, false)) return;
    esp_err_t err = app_physical_fuse_reset();
    if (err != ESP_OK) {
        reply_err(id, "nvs_commit_failed", esp_err_to_name(err));
        return;
    }
    reply_ok(id, "{\"fuse_count\":0,\"fuse_locked\":false}");
}

static void handle_sys_factory_wipe(const char *id, const char *params, size_t plen)
{
    /* Strictly requires physical BOOT button on provisioned devices (unprovisioned/faulted allowed). */
    if (!nvs_store_has_fault() && !check_write_gate(id, false)) return;
    char confirm[32];
    if (!json_get_string(params, plen, "confirm_wipe", confirm, sizeof(confirm)) ||
        strcmp(confirm, "ERASE_ALL") != 0) {
        reply_err(id, "confirm_required", "confirm_wipe must be \"ERASE_ALL\"");
        return;
    }
    /* Execute wipe synchronously BEFORE reporting wiped:true. */
    esp_err_t err = app_factory_wipe_sync();
    if (err != ESP_OK) {
        reply_err(id, "factory_wipe_failed", esp_err_to_name(err));
        return;
    }
    reply_ok(id, "{\"wiped\":true,\"rebooting\":true}");
    vTaskDelay(pdMS_TO_TICKS(150));
    esp_restart();
}

static void process_line(const char *line, size_t len)
{
    if (len < 2 || line[0] != '{') return;

    char proto[24], id[48], cmd[32];
    if (!json_get_string(line, len, "proto", proto, sizeof(proto)) ||
        strcmp(proto, "iosbk-prov-v1") != 0) {
        return;
    }
    if (!json_get_string(line, len, "id", id, sizeof(id))) {
        id[0] = '\0';
    }
    if (!json_get_string(line, len, "cmd", cmd, sizeof(cmd))) {
        reply_err(id, "invalid_command", "Missing cmd field");
        return;
    }

    const char *params = "{}";
    size_t plen = 2;
    (void)json_get_object(line, len, "params", &params, &plen);

    if (strcmp(cmd, "sys.hello") == 0) {
        handle_sys_hello(id);
    } else if (strcmp(cmd, "sec.init_nvs_hmac") == 0) {
        handle_sec_init_nvs_hmac(id, params, plen);
    } else if (strcmp(cmd, "tls.ensure_cert") == 0) {
        handle_tls_ensure_cert(id, params, plen);
    } else if (strcmp(cmd, "provision.apply") == 0) {
        handle_provision_apply(id, params, plen);
    } else if (strcmp(cmd, "ble.pair_window") == 0) {
        handle_ble_pair_window(id, params, plen);
    } else if (strcmp(cmd, "fuse.reset") == 0) {
        handle_fuse_reset(id);
    } else if (strcmp(cmd, "sys.factory_wipe") == 0) {
        handle_sys_factory_wipe(id, params, plen);
    } else {
        reply_err(id, "unknown_command", cmd);
    }
}

static void feed_rx_bytes(const uint8_t *chunk, int n,
                          char *line_buf, size_t buf_cap,
                          size_t *pos, bool *discarding)
{
    for (int i = 0; i < n; i++) {
        char c = (char)chunk[i];
        if (c == '\r') continue;
        if (c == '\n') {
            if (*discarding) {
                *discarding = false;
                *pos = 0;
            } else if (*pos > 0) {
                line_buf[*pos] = '\0';
                process_line(line_buf, *pos);
                iosbk_zeroize(line_buf, *pos);
                *pos = 0;
            }
        } else if (*discarding) {
            continue;
        } else if (*pos + 1 < buf_cap) {
            line_buf[(*pos)++] = c;
        } else {
            /* Overlong line: zeroize and discard remaining bytes until newline */
            iosbk_zeroize(line_buf, buf_cap);
            *pos = 0;
            *discarding = true;
        }
    }
}

static void serial_rx_task(void *arg)
{
    (void)arg;
    static char line_jtag[1536];
    static char line_uart[1536];
    size_t pos_jtag = 0, pos_uart = 0;
    bool disc_jtag = false, disc_uart = false;
    uint8_t chunk[128];

    for (;;) {
        bool any = false;
        if (s_jtag_ready) {
            int n = usb_serial_jtag_read_bytes(chunk, sizeof(chunk), 0);
            if (n > 0) {
                any = true;
                feed_rx_bytes(chunk, n, line_jtag, sizeof(line_jtag), &pos_jtag, &disc_jtag);
            }
        }
        if (s_uart_ready) {
            int n = uart_read_bytes(UART_NUM_0, chunk, sizeof(chunk), 0);
            if (n > 0) {
                any = true;
                feed_rx_bytes(chunk, n, line_uart, sizeof(line_uart), &pos_uart, &disc_uart);
            }
        }
        if (!any) {
            vTaskDelay(pdMS_TO_TICKS(20));
        }
    }
}

esp_err_t serial_prov_init(void)
{
    s_tx_mutex = xSemaphoreCreateMutex();
    if (!s_tx_mutex) return ESP_ERR_NO_MEM;

    /* Support BOTH native USB-Serial/JTAG (C3 SuperMini / S3 Zero) and UART0 bridge (DevKitC/M CH343/CP210x). */
    usb_serial_jtag_driver_config_t jcfg = {
        .tx_buffer_size = 1024,
        .rx_buffer_size = 2048,
    };
    if (usb_serial_jtag_driver_install(&jcfg) == ESP_OK) {
        s_jtag_ready = true;
    }

    uart_config_t ucfg = {
        .baud_rate = 115200,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    if (uart_driver_install(UART_NUM_0, 2048, 1024, 0, NULL, 0) == ESP_OK) {
        (void)uart_param_config(UART_NUM_0, &ucfg);
        (void)uart_set_pin(UART_NUM_0, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE,
                           UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
        s_uart_ready = true;
    }

    if (!s_jtag_ready && !s_uart_ready) {
        return ESP_FAIL;
    }

    /* Route ESP_LOG through our TX mutex so logs never interleave mid-NDJSON line on either port. */
    esp_log_set_vprintf(locked_log_vprintf);

    if (xTaskCreate(serial_rx_task, "serial_prov", 8192, NULL, 6, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "Dual Serial NDJSON provisioner ready (jtag=%d uart0=%d proto=iosbk-prov-v1)",
             s_jtag_ready ? 1 : 0, s_uart_ready ? 1 : 0);
    return ESP_OK;
}
