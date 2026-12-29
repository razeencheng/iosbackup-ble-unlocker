#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#include "app_state.h"
#include "app_types.h"
#include "ble_hid.h"
#include "btn_led.h"
#include "crypto_split.h"
#include "fuse_nvs.h"
#include "https_srv.h"
#include "nvs_store.h"
#include "serial_prov.h"
#include "tls_cert.h"

static const char *TAG = "main";

static SemaphoreHandle_t s_state_mutex = NULL;
static SemaphoreHandle_t s_op_mutex = NULL;

static bool s_provisioned = false;
static bool s_provision_load_fault = false;
static bool s_rf_active = false;
static bool s_wifi_initialized = false;
static bool s_wifi_connected = false;
static char s_ip_str[16] = "";

static prov_cfg_blob_t s_cfg;
static fuse_state_t s_fuse;
static challenge_store_t s_challenges;
static serial_gate_t s_serial_gate;

static esp_timer_handle_t s_wifi_reconnect_timer = NULL;

typedef struct {
    char ssid[IOSBK_WIFI_SSID_MAX + 1];
    char pass[IOSBK_WIFI_PASS_MAX + 1];
    char ble_name[IOSBK_BLE_NAME_MAX + 1];
    char ble_passkey[IOSBK_BLE_PASSKEY_LEN + 1];
    bool pending;
} radio_ctrl_req_t;

static TaskHandle_t s_radio_task = NULL;
static radio_ctrl_req_t s_radio_req;

const char *app_fw_version(void)
{
    const esp_app_desc_t *desc = esp_app_get_description();
    if (desc && desc->version[0] != '\0') {
        return desc->version;
    }
    return CONFIG_IOSBK_FW_VERSION;
}

bool app_lock_state(uint32_t timeout_ms)
{
    if (!s_state_mutex) return false;
    return xSemaphoreTake(s_state_mutex, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
}

void app_unlock_state(void)
{
    if (s_state_mutex) xSemaphoreGive(s_state_mutex);
}

bool app_try_lock_op(void)
{
    if (!s_op_mutex) return false;
    return xSemaphoreTake(s_op_mutex, 0) == pdTRUE;
}

bool app_lock_op(uint32_t timeout_ms)
{
    if (!s_op_mutex) return false;
    return xSemaphoreTake(s_op_mutex, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
}

void app_unlock_op(void)
{
    if (s_op_mutex) xSemaphoreGive(s_op_mutex);
}

bool app_is_provisioned(void)     { return s_provisioned; }
bool app_is_rf_active(void)       { return s_rf_active; }
bool app_is_wifi_connected(void)  { return s_wifi_connected; }
bool app_is_https_ready(void)     { return s_wifi_connected && https_srv_is_running(); }

void app_sync_led_state(void)
{
    if (nvs_store_has_fault() || s_provision_load_fault || fuse_state_is_locked(&s_fuse)) {
        btn_led_set_mode(LED_MODE_FUSE_LOCKED);
        return;
    }
    if (!s_provisioned) {
        btn_led_set_mode(LED_MODE_UNPROVISIONED);
        return;
    }
    ble_hid_status_t bst;
    ble_hid_get_status(&bst);
    if (bst.pairing_window) {
        btn_led_set_mode(LED_MODE_PAIRING);
        return;
    }
    if (!s_wifi_connected || !https_srv_is_running()) {
        btn_led_set_mode(LED_MODE_CONNECTING);
        return;
    }
    if (bst.keyboard_ready) {
        btn_led_set_mode(LED_MODE_READY_CONNECTED);
    } else {
        btn_led_set_mode(LED_MODE_READY_DISCONNECTED);
    }
}

void app_get_ip_str(char out[16])
{
    if (!out) return;
    if (app_lock_state(200)) {
        strncpy(out, s_ip_str, 15);
        out[15] = '\0';
        app_unlock_state();
    } else {
        out[0] = '\0';
    }
}

bool app_get_cfg_snapshot(prov_cfg_blob_t *out)
{
    if (!out || !s_provisioned) return false;
    bool ok = false;
    if (app_lock_state(500)) {
        if (s_provisioned) {
            *out = s_cfg;
            ok = true;
        }
        app_unlock_state();
    }
    return ok;
}

bool app_get_sec_snapshot(prov_sec_blob_t *out, uint8_t *hmac_sec, size_t *hmac_sec_len)
{
    if (!out || !s_provisioned) return false;
    if (hmac_sec_len) *hmac_sec_len = 0;
    if (!nvs_store_load_sec(out)) return false;
    if (hmac_sec && hmac_sec_len) {
        (void)nvs_store_load_hmac_secondary(hmac_sec, IOSBK_HMAC_MAX_LEN, hmac_sec_len);
    }
    return true;
}

fuse_state_t *app_get_fuse_state(void)           { return &s_fuse; }
challenge_store_t *app_get_challenge_store(void) { return &s_challenges; }
serial_gate_t *app_get_serial_gate(void)         { return &s_serial_gate; }

static void wifi_reconnect_cb(void *arg)
{
    (void)arg;
    if (s_wifi_initialized && !s_wifi_connected) {
        esp_wifi_connect();
    }
}

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        /* Proven ESP32-C3/S3 2.4GHz Wi-Fi/BLE coexistence tuning: 20MHz BW, 14dBm TX, MIN_MODEM PS. */
        esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW20);
        esp_wifi_set_max_tx_power(56);
        esp_wifi_set_ps(WIFI_PS_MIN_MODEM);
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        s_wifi_connected = false;
        if (app_lock_state(200)) {
            s_ip_str[0] = '\0';
            app_unlock_state();
        }
        serial_prov_emit_wifi_state(false, "", false);
        app_sync_led_state();
        if (s_wifi_reconnect_timer) {
            esp_timer_stop(s_wifi_reconnect_timer);
            esp_timer_start_once(s_wifi_reconnect_timer, 3000 * 1000LL);
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)data;
        char ipbuf[16];
        snprintf(ipbuf, sizeof(ipbuf), IPSTR, IP2STR(&ev->ip_info.ip));
        if (app_lock_state(200)) {
            strncpy(s_ip_str, ipbuf, sizeof(s_ip_str) - 1);
            s_ip_str[sizeof(s_ip_str) - 1] = '\0';
            app_unlock_state();
        }
        s_wifi_connected = true;
        ESP_LOGI(TAG, "Wi-Fi STA connected (free_heap=%u)", (unsigned)esp_get_free_heap_size());
        esp_err_t herr = https_srv_start();
        bool hready = (herr == ESP_OK && https_srv_is_running());
        app_sync_led_state();
        serial_prov_emit_wifi_state(true, ipbuf, hready);
    }
}

static esp_err_t start_wifi_sta(const char *ssid, const char *pass)
{
    bool was_initialized = s_wifi_initialized;
    if (!s_wifi_initialized) {
        ESP_ERROR_CHECK(esp_netif_init());
        esp_netif_create_default_wifi_sta();
        wifi_init_config_t wcfg = WIFI_INIT_CONFIG_DEFAULT();
        ESP_ERROR_CHECK(esp_wifi_init(&wcfg));
        ESP_ERROR_CHECK(esp_event_handler_instance_register(
            WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event_handler, NULL, NULL));
        ESP_ERROR_CHECK(esp_event_handler_instance_register(
            IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event_handler, NULL, NULL));
        const esp_timer_create_args_t targs = { .callback = wifi_reconnect_cb, .name = "wifi_reconn" };
        ESP_ERROR_CHECK(esp_timer_create(&targs, &s_wifi_reconnect_timer));
        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
        s_wifi_initialized = true;
        s_rf_active = true;
    } else {
        esp_wifi_disconnect();
    }

    wifi_config_t sta = {0};
    /* wifi_sta_config_t.ssid is uint8_t[32] and password is uint8_t[64] (not NUL-terminated at max len). */
    size_t slen = strlen(ssid);
    if (slen > sizeof(sta.sta.ssid)) slen = sizeof(sta.sta.ssid);
    memcpy(sta.sta.ssid, ssid, slen);
    if (pass && pass[0] != '\0') {
        size_t plen = strlen(pass);
        if (plen > sizeof(sta.sta.password)) plen = sizeof(sta.sta.password);
        memcpy(sta.sta.password, pass, plen);
    }
    sta.sta.threshold.authmode = (pass && pass[0] != '\0') ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    sta.sta.pmf_cfg.capable = true;
    sta.sta.pmf_cfg.required = false;

    esp_err_t err = esp_wifi_set_config(WIFI_IF_STA, &sta);
    iosbk_zeroize(&sta, sizeof(sta));
    if (err != ESP_OK) return err;

    err = esp_wifi_start();
    /* On initial start, WIFI_EVENT_STA_START already triggers esp_wifi_connect(). */
    if (was_initialized && err == ESP_OK) {
        esp_wifi_connect();
    }
    return err;
}

static void radio_ctrl_task(void *arg)
{
    (void)arg;
    radio_ctrl_req_t local;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        for (;;) {
            bool has_work = false;
            if (app_lock_state(500)) {
                if (s_radio_req.pending) {
                    local = s_radio_req;
                    iosbk_zeroize(&s_radio_req, sizeof(s_radio_req));
                    has_work = true;
                }
                app_unlock_state();
            }
            if (!has_work) break;

            s_rf_active = true;
            app_sync_led_state();
            (void)start_wifi_sta(local.ssid, local.pass);
            (void)ble_hid_start(local.ble_name, local.ble_passkey);
            app_sync_led_state();
            iosbk_zeroize(&local, sizeof(local));
        }
    }
}

esp_err_t app_apply_provision_async(const prov_cfg_blob_t *cfg,
                                    const prov_sec_blob_t *sec,
                                    const char *wifi_pass)
{
    if (!cfg || !sec || !iosbk_validate_ble_passkey(sec->ble_passkey)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (nvs_store_has_fault() || s_radio_task == NULL) {
        return ESP_ERR_INVALID_STATE;
    }

    /* Serialize provisioning with unlock/confirm/reset/wipe via unified operation mutex. */
    if (!app_lock_op(3000)) {
        return ESP_ERR_TIMEOUT;
    }
    if (!app_lock_state(1000)) {
        app_unlock_op();
        return ESP_ERR_TIMEOUT;
    }
    bool was_provisioned = s_provisioned;
    app_unlock_state();

    /* Persist initial 0/2 fuse record BEFORE committing prov2 on first provisioning. */
    if (!was_provisioned && !fuse_state_is_locked(&s_fuse)) {
        if (!fuse_state_physical_reset(&s_fuse)) {
            app_unlock_op();
            return ESP_FAIL;
        }
    }

    esp_err_t err = nvs_store_save_provision(cfg, sec, wifi_pass);
    if (err != ESP_OK) {
        app_unlock_op();
        return err;
    }

    /* Wait unconditionally for state mutex so RAM state cannot diverge from committed NVS. */
    (void)app_lock_state(portMAX_DELAY);
    s_cfg = *cfg;
    s_cfg.flags |= 1U;
    s_provisioned = true;
    s_provision_load_fault = false;
    /* Open SESSION gate (only for Step 3 ble.pair_window), NOT physical BOOT gate. */
    serial_gate_open_session(&s_serial_gate, esp_timer_get_time(), IOSBK_SERIAL_GATE_SEC);

    iosbk_zeroize(&s_radio_req, sizeof(s_radio_req));
    strncpy(s_radio_req.ssid, cfg->wifi_ssid, IOSBK_WIFI_SSID_MAX);
    if (wifi_pass) strncpy(s_radio_req.pass, wifi_pass, IOSBK_WIFI_PASS_MAX);
    strncpy(s_radio_req.ble_name, cfg->ble_name, IOSBK_BLE_NAME_MAX);
    memcpy(s_radio_req.ble_passkey, sec->ble_passkey, IOSBK_BLE_PASSKEY_LEN);
    s_radio_req.ble_passkey[IOSBK_BLE_PASSKEY_LEN] = '\0';
    s_radio_req.pending = true;
    app_unlock_state();

    /* Signal the pre-created persistent radio worker task (cannot fail on post-commit OOM). */
    xTaskNotifyGive(s_radio_task);
    app_unlock_op();
    return ESP_OK;
}

esp_err_t app_start_ble_pair_window(uint32_t duration_sec)
{
    if (!s_provisioned) return ESP_ERR_INVALID_STATE;
    return ble_hid_open_pairing_window(duration_sec);
}

esp_err_t app_physical_fuse_reset(void)
{
    if (!app_lock_op(3000)) {
        return ESP_ERR_TIMEOUT;
    }
    bool ok = fuse_state_physical_reset(&s_fuse);
    app_unlock_op();
    if (ok) {
        app_sync_led_state();
        ESP_LOGI(TAG, "hardware fuse reset to 0/%d", IOSBK_FUSE_MAX);
        return ESP_OK;
    }
    return ESP_FAIL;
}

void app_open_physical_serial_gate(uint32_t duration_sec)
{
    if (app_lock_state(500)) {
        serial_gate_open_physical(&s_serial_gate, esp_timer_get_time(), duration_sec);
        app_unlock_state();
        ESP_LOGI(TAG, "physical BOOT serial write gate opened for %u s", (unsigned)duration_sec);
    }
}

esp_err_t app_factory_wipe_sync(void)
{
    if (!app_lock_op(3000)) {
        return ESP_ERR_TIMEOUT;
    }
    ESP_LOGW(TAG, "performing factory wipe (preserving eFuse HMAC_UP)");
    https_srv_stop();
    (void)ble_hid_clear_bonds();
    esp_err_t err = nvs_store_factory_wipe();
    if (err == ESP_OK) {
        if (app_lock_state(500)) {
            s_provisioned = false;
            s_provision_load_fault = false;
            iosbk_zeroize(&s_cfg, sizeof(s_cfg));
            iosbk_zeroize(&s_radio_req, sizeof(s_radio_req));
            serial_gate_init(&s_serial_gate);
            app_unlock_state();
        }
    }
    app_unlock_op();
    return err;
}

esp_err_t app_factory_wipe_and_reboot(void)
{
    esp_err_t err = app_factory_wipe_sync();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "factory wipe failed: %s", esp_err_to_name(err));
        return err;
    }
    vTaskDelay(pdMS_TO_TICKS(150));
    esp_restart();
    return ESP_OK;
}

void app_notify_ble_bonded_ready(void)
{
    ble_hid_status_t bst;
    ble_hid_get_status(&bst);
    app_sync_led_state();
    serial_prov_emit_ble_bonded(bst.bonded, bst.connected, bst.encrypted,
                                bst.authenticated, bst.hid_subscribed);
}

void app_notify_ble_pair_timeout(void)
{
    app_sync_led_state();
    serial_prov_emit_ble_pair_timeout();
}

void app_notify_ble_advertising(const char *mode, const char *ble_name, uint32_t timeout_sec)
{
    serial_prov_emit_ble_advertising(mode, ble_name, timeout_sec);
}

void app_log_status_echo(void)
{
    ble_hid_status_t bst;
    ble_hid_get_status(&bst);
    ESP_LOGI(TAG, "STATUS v=%s provisioned=%d wifi=%d https=%d ble_ready=%d fuse=%u/%u locked=%d nvs_fault=%d heap=%u/%u",
             app_fw_version(),
             s_provisioned ? 1 : 0,
             s_wifi_connected ? 1 : 0,
             https_srv_is_running() ? 1 : 0,
             bst.keyboard_ready ? 1 : 0,
             (unsigned)fuse_state_count(&s_fuse),
             (unsigned)IOSBK_FUSE_MAX,
             fuse_state_is_locked(&s_fuse) ? 1 : 0,
             nvs_store_has_fault() ? 1 : 0,
             (unsigned)esp_get_free_heap_size(),
             (unsigned)esp_get_minimum_free_heap_size());
}

void app_main(void)
{
    s_state_mutex = xSemaphoreCreateMutex();
    s_op_mutex = xSemaphoreCreateMutex();
    challenge_store_init(&s_challenges);
    serial_gate_init(&s_serial_gate);

    ESP_ERROR_CHECK(esp_event_loop_create_default());
    /* Do not abort or silently erase NVS on fault; enter safe maintenance state instead. */
    esp_err_t nvs_err = nvs_store_init();
    if (nvs_err != ESP_OK) {
        ESP_LOGE(TAG, "NVS init degraded (%s); HID paused until operator recovery", esp_err_to_name(nvs_err));
    }

    /* Pre-create single persistent radio worker task so provisioning never fails on post-commit OOM. */
    memset(&s_radio_req, 0, sizeof(s_radio_req));
    BaseType_t rtok = xTaskCreate(radio_ctrl_task, "radio_ctrl", 4096, NULL, 5, &s_radio_task);
    ESP_ERROR_CHECK(rtok == pdPASS ? ESP_OK : ESP_ERR_NO_MEM);

    int led_gpio = -1;
    bool led_active_low =
#ifdef CONFIG_IOSBK_LED_ACTIVE_LOW
        true;
#else
        false;
#endif

    prov_sec_blob_t boot_sec;
    char wifi_pass[IOSBK_WIFI_PASS_MAX + 1];
    memset(&boot_sec, 0, sizeof(boot_sec));
    memset(wifi_pass, 0, sizeof(wifi_pass));

    if (!nvs_store_has_fault()) {
        nvs_load_status_t pst = nvs_store_load_provision(&s_cfg, &boot_sec, wifi_pass, sizeof(wifi_pass));
        if (pst == NVS_LOAD_OK && (s_cfg.flags & 1U) && iosbk_validate_ble_passkey(boot_sec.ble_passkey)) {
            s_provisioned = true;
            if (s_cfg.led_gpio >= 0) led_gpio = s_cfg.led_gpio;
            if (s_cfg.led_active_low <= 1) led_active_low = (s_cfg.led_active_low != 0);
        } else if (pst == NVS_LOAD_ERROR || (pst == NVS_LOAD_OK && (s_cfg.flags & 1U))) {
            /* Provisioning blob exists but is corrupted or lacks a valid passkey: fail closed. */
            s_provision_load_fault = true;
            iosbk_zeroize(&s_cfg, sizeof(s_cfg));
            ESP_LOGE(TAG, "provisioning load failed/corrupt; radio startup aborted until re-provision or factory wipe");
        }
    }

    fuse_storage_ops_t fops = {
        .load = nvs_store_load_fuse,
        .commit = nvs_store_commit_fuse,
        .ctx = NULL,
    };
    /* Pass provisioned/fault state so missing or corrupt fuse fails closed. */
    fuse_state_init(&s_fuse, fops, s_provisioned || nvs_store_has_fault() || s_provision_load_fault);

    if (!nvs_store_has_fault()) {
        tls_cert_load_cached();
    }

    ESP_ERROR_CHECK(btn_led_init(led_gpio, led_active_low));
    ESP_ERROR_CHECK(serial_prov_init());

    ESP_LOGI(TAG, "iosbackup-ble-unlocker v%s booted (provisioned=%d nvs_hmac=%d nvs_fault=%d fuse=%u/%u locked=%d free_heap=%u)",
             app_fw_version(),
             s_provisioned ? 1 : 0,
             nvs_store_is_hmac_encrypted() ? 1 : 0,
             (nvs_store_has_fault() || s_provision_load_fault) ? 1 : 0,
             (unsigned)fuse_state_count(&s_fuse),
             (unsigned)IOSBK_FUSE_MAX,
             fuse_state_is_locked(&s_fuse) ? 1 : 0,
             (unsigned)esp_get_free_heap_size());

    if (s_provisioned && !nvs_store_has_fault() && !s_provision_load_fault) {
        app_sync_led_state();

        char passkey[IOSBK_BLE_PASSKEY_LEN + 1];
        memcpy(passkey, boot_sec.ble_passkey, IOSBK_BLE_PASSKEY_LEN);
        passkey[IOSBK_BLE_PASSKEY_LEN] = '\0';

        s_rf_active = true;
        (void)start_wifi_sta(s_cfg.wifi_ssid, wifi_pass);
        (void)ble_hid_start(s_cfg.ble_name, passkey);
        iosbk_zeroize(passkey, sizeof(passkey));
    } else {
        /* Keep RF (Wi-Fi + BLE) completely OFF until provisioned so eFuse burn is safe. */
        app_sync_led_state();
        ESP_LOGI(TAG, "unprovisioned/maintenance mode: RF disabled, awaiting USB-Serial provisioning");
    }

    iosbk_zeroize(&boot_sec, sizeof(boot_sec));
    iosbk_zeroize(wifi_pass, sizeof(wifi_pass));
}
