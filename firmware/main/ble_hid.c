#include "ble_hid.h"

#include <stdlib.h>
#include <string.h>

#include "esp_hid_common.h"
#include "esp_hidd.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "freertos/task.h"
#include "host/ble_att.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "host/ble_hs.h"
#include "host/ble_hs_id.h"
#include "host/ble_sm.h"
#include "host/ble_store.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"

#include "app_state.h"
#include "ble_policy.h"
#include "btn_led.h"
#include "crypto_split.h"
#include "hid_keymap.h"

void ble_store_config_init(void);

static const char *TAG = "ble_hid";

#define APPEARANCE_HID_KEYBOARD  0x03C1
#define HID_SERVICE_UUID         0x1812
#define HID_UUID16_BOOT_KBD_INP  0x2A22
#define HID_UUID16_DSC_RPT_REF   0x2908
#define HID_REPORT_TYPE_INPUT    1

#define UNLOCKER_VID             0xE502
#define UNLOCKER_PID             0x1701
#define UNLOCKER_VERSION         0x0100

#define ADV_RETRY_DELAY_US       (500 * 1000LL)
#define SEC_INITIATE_DELAY_US    (1200 * 1000LL)
/* Tight 4.5s unencrypted watchdog when bonded: rapidly drops any stranger lacking LTK. */
#define UNENC_WD_BONDED_US       (4500 * 1000LL)
#define UNENC_WD_PAIRING_US      (30 * 1000 * 1000LL)

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static esp_hidd_dev_t *s_dev = NULL;
static bool s_started = false;
static bool s_synced = false;
static uint8_t s_own_addr_type = BLE_OWN_ADDR_PUBLIC;

static char s_ble_name[IOSBK_BLE_NAME_MAX + 1] = "KeyPad-Unlocker";
static uint32_t s_passkey_num = 0;
static bool s_passkey_configured = false;

static bool s_advertising = false;
static bool s_pairing_window = false;
static bool s_fast_reconnect = false;
static bool s_connected = false;
static bool s_encrypted = false;
static bool s_authenticated = false;
static bool s_bonded_link = false;
static bool s_conn_params_requested = false;
static bool s_kbd_report_subscribed = false;
static bool s_kbd_boot_subscribed = false;
static bool s_notified_bonded = false;
static uint8_t s_protocol_mode = ESP_HID_PROTOCOL_MODE_REPORT;
static uint16_t s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static uint32_t s_conn_epoch = 1;

static uint16_t s_kbd_report_handle = 0;
static uint16_t s_kbd_boot_handle = 0;
static ble_gatt_register_fn *s_prev_gatts_register_cb = NULL;

static esp_timer_handle_t s_adv_retry_timer = NULL;
static esp_timer_handle_t s_sec_retry_timer = NULL;
static esp_timer_handle_t s_unenc_wd_timer = NULL;
static esp_timer_handle_t s_pair_timeout_timer = NULL;

static inline bool active_kbd_subscribed_locked(void)
{
    return (s_protocol_mode == ESP_HID_PROTOCOL_MODE_BOOT)
               ? s_kbd_boot_subscribed
               : s_kbd_report_subscribed;
}

static uint8_t get_bond_count(void)
{
    int cnt = 0;
    if (ble_store_util_count(BLE_STORE_OBJ_TYPE_OUR_SEC, &cnt) != 0) {
        return 0;
    }
    return (uint8_t)cnt;
}

static void query_live_sec(uint16_t h, bool *enc, bool *auth, bool *bonded)
{
    *enc = false;
    *auth = false;
    *bonded = false;
    if (h == BLE_HS_CONN_HANDLE_NONE) return;
    struct ble_gap_conn_desc desc;
    if (ble_gap_conn_find(h, &desc) == 0) {
        *enc = (desc.sec_state.encrypted != 0);
        *auth = (desc.sec_state.authenticated != 0);
        *bonded = (desc.sec_state.bonded != 0);
    }
}

static void stop_link_timers(void)
{
    if (s_sec_retry_timer) esp_timer_stop(s_sec_retry_timer);
    if (s_unenc_wd_timer) esp_timer_stop(s_unenc_wd_timer);
}

static void schedule_adv_retry(void)
{
    if (s_adv_retry_timer) {
        esp_timer_stop(s_adv_retry_timer);
        esp_timer_start_once(s_adv_retry_timer, ADV_RETRY_DELAY_US);
    }
}

static void reset_link_locked(void)
{
    s_connected = false;
    s_encrypted = false;
    s_authenticated = false;
    s_bonded_link = false;
    s_conn_params_requested = false;
    s_kbd_report_subscribed = false;
    s_kbd_boot_subscribed = false;
    s_notified_bonded = false;
    s_protocol_mode = ESP_HID_PROTOCOL_MODE_REPORT;
    s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    s_conn_epoch++;
    if (s_conn_epoch == 0) s_conn_epoch = 1;
}

static void sync_led_state(void)
{
    app_sync_led_state();
}

static void request_ios_conn_params(uint16_t conn_handle)
{
    /* Apple Accessory Design Guidelines + 2.4GHz Wi-Fi/BLE coexistence */
    struct ble_gap_upd_params upd = {
        .itvl_min = 12,               /* 15.0 ms */
        .itvl_max = 24,               /* 30.0 ms */
        .latency = 4,
        .supervision_timeout = 400,   /* 4000 ms */
        .min_ce_len = 0,
        .max_ce_len = 0,
    };
    int rc = ble_gap_update_params(conn_handle, &upd);
    ESP_LOGI(TAG, "requested iOS coex conn params (handle=%u rc=%d)", (unsigned)conn_handle, rc);
}

static void maybe_complete_pairing_notification(void)
{
    bool fire = false;
    taskENTER_CRITICAL(&s_mux);
    bool ready = s_connected && s_encrypted && s_authenticated && s_bonded_link &&
                 active_kbd_subscribed_locked();
    if (ready && !s_notified_bonded) {
        s_notified_bonded = true;
        if (s_pairing_window) {
            s_pairing_window = false;
        }
        fire = true;
    }
    taskEXIT_CRITICAL(&s_mux);

    if (fire) {
        if (s_pair_timeout_timer) esp_timer_stop(s_pair_timeout_timer);
        ESP_LOGI(TAG, "BLE HID bonded + MITM encrypted + CCCD subscribed (ready)");
        app_notify_ble_bonded_ready();
        sync_led_state();
    }
}

static int gap_event_cb(struct ble_gap_event *event, void *arg);

static esp_err_t start_advertising_internal(void)
{
    if (!s_synced) return ESP_ERR_INVALID_STATE;

    bool pairing = false;
    bool fast = false;
    bool connected = false;
    char name_copy[IOSBK_BLE_NAME_MAX + 1];

    taskENTER_CRITICAL(&s_mux);
    pairing = s_pairing_window;
    fast = s_fast_reconnect;
    connected = s_connected;
    strncpy(name_copy, s_ble_name, sizeof(name_copy) - 1);
    name_copy[sizeof(name_copy) - 1] = '\0';
    taskEXIT_CRITICAL(&s_mux);

    if (connected) return ESP_OK;

    if (ble_gap_adv_active()) {
        ble_gap_adv_stop();
    }

    uint8_t bonds = get_bond_count();
    ble_adv_policy_t pol = ble_policy_select_adv(pairing, bonds);
    if (!pol.should_advertise) {
        /* Unbonded and outside pairing window: stay silent until user opens pairing window. */
        taskENTER_CRITICAL(&s_mux);
        s_advertising = false;
        taskEXIT_CRITICAL(&s_mux);
        sync_led_state();
        return ESP_OK;
    }

    struct ble_hs_adv_fields fields = {0};
    fields.appearance = APPEARANCE_HID_KEYBOARD;
    fields.appearance_is_present = 1;
    static const ble_uuid16_t hid_uuid = BLE_UUID16_INIT(HID_SERVICE_UUID);
    fields.uuids16 = &hid_uuid;
    fields.num_uuids16 = 1;
    fields.uuids16_is_complete = 1;

    struct ble_gap_adv_params params = {0};
    params.conn_mode = BLE_GAP_CONN_MODE_UND;
    params.filter_policy = BLE_HCI_ADV_FILT_NONE;

    if (pol.discoverable) {
        fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
        params.disc_mode = BLE_GAP_DISC_MODE_GEN;
        params.itvl_min = 0x30; /* 30 ms */
        params.itvl_max = 0x50; /* 50 ms */
    } else {
        /* BONDED_SILENT: non-discoverable & no name exposed in scan response, while keeping
         * BLE_HCI_ADV_FILT_NONE so iOS 15-min rotated RPAs are never dropped at link layer.
         * Host-layer gates (no passkey outside pairing window + SM_LVL=3 + 4.5s unenc WD +
         * post-encryption peer_id_addr check) enforce strict 1:1 security. */
        fields.flags = BLE_HS_ADV_F_BREDR_UNSUP;
        params.disc_mode = BLE_GAP_DISC_MODE_NON;
        params.itvl_min = fast ? 0x20 : 0x50; /* 20ms fast reconnect vs 50ms steady */
        params.itvl_max = fast ? 0x30 : 0x80; /* 30ms fast reconnect vs 80ms steady */
    }

    int rc = ble_gap_adv_set_fields(&fields);
    if (rc != 0) {
        ESP_LOGE(TAG, "adv_set_fields failed: %d", rc);
        schedule_adv_retry();
        return ESP_FAIL;
    }

    struct ble_hs_adv_fields rsp = {0};
    if (pol.include_name) {
        size_t nlen = strlen(name_copy);
        if (nlen > IOSBK_BLE_NAME_MAX) nlen = IOSBK_BLE_NAME_MAX;
        rsp.name = (const uint8_t *)name_copy;
        rsp.name_len = nlen;
        rsp.name_is_complete = 1;
    }
    rc = ble_gap_adv_rsp_set_fields(&rsp);
    if (rc != 0) {
        ESP_LOGE(TAG, "adv_rsp_set_fields failed: %d", rc);
        schedule_adv_retry();
        return ESP_FAIL;
    }

    rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER, &params, gap_event_cb, NULL);
    if (rc == 0 || rc == BLE_HS_EALREADY) {
        taskENTER_CRITICAL(&s_mux);
        s_advertising = true;
        taskEXIT_CRITICAL(&s_mux);
        ESP_LOGI(TAG, "BLE advertising started (mode=%s, disc=%d, filt=NONE, fast=%d)",
                 pol.discoverable ? "pairing" : "bonded_silent",
                 pol.discoverable ? 1 : 0, fast ? 1 : 0);
        sync_led_state();
        return ESP_OK;
    } else {
        ESP_LOGE(TAG, "adv_start failed: %d", rc);
        schedule_adv_retry();
        return ESP_FAIL;
    }
}

static void adv_retry_cb(void *arg)
{
    (void)arg;
    start_advertising_internal();
}

static void pair_timeout_cb(void *arg)
{
    (void)arg;
    bool was_pairing = false;
    taskENTER_CRITICAL(&s_mux);
    if (s_pairing_window) {
        s_pairing_window = false;
        was_pairing = true;
    }
    taskEXIT_CRITICAL(&s_mux);

    if (was_pairing) {
        ESP_LOGW(TAG, "BLE pairing window timed out");
        if (ble_gap_adv_active()) {
            ble_gap_adv_stop();
        }
        taskENTER_CRITICAL(&s_mux);
        s_advertising = false;
        taskEXIT_CRITICAL(&s_mux);
        app_notify_ble_pair_timeout();
        start_advertising_internal();
        sync_led_state();
    }
}

static void sec_retry_cb(void *arg)
{
    (void)arg;
    uint16_t h;
    taskENTER_CRITICAL(&s_mux);
    h = s_connected ? s_conn_handle : BLE_HS_CONN_HANDLE_NONE;
    taskEXIT_CRITICAL(&s_mux);
    if (h == BLE_HS_CONN_HANDLE_NONE) return;

    bool enc, auth, bonded;
    query_live_sec(h, &enc, &auth, &bonded);
    if (enc && auth) {
        bool need_params = false;
        taskENTER_CRITICAL(&s_mux);
        if (s_conn_handle == h) {
            s_encrypted = enc;
            s_authenticated = auth;
            s_bonded_link = bonded;
            if (!s_conn_params_requested) {
                s_conn_params_requested = true;
                need_params = true;
            }
        }
        taskEXIT_CRITICAL(&s_mux);
        if (s_unenc_wd_timer) esp_timer_stop(s_unenc_wd_timer);
        if (need_params) request_ios_conn_params(h);
        maybe_complete_pairing_notification();
        return;
    }

    int rc = ble_gap_security_initiate(h);
    ESP_LOGI(TAG, "delayed security_initiate handle=%u rc=%d", (unsigned)h, rc);
}

static void unenc_wd_cb(void *arg)
{
    (void)arg;
    uint16_t h;
    taskENTER_CRITICAL(&s_mux);
    h = s_connected ? s_conn_handle : BLE_HS_CONN_HANDLE_NONE;
    taskEXIT_CRITICAL(&s_mux);
    if (h == BLE_HS_CONN_HANDLE_NONE) return;

    bool enc, auth, bonded;
    query_live_sec(h, &enc, &auth, &bonded);
    if (enc && auth) return;

    ESP_LOGW(TAG, "terminating unencrypted/unauthenticated BLE link handle=%u", (unsigned)h);
    ble_gap_terminate(h, BLE_ERR_REM_USER_CONN_TERM);
}

static void chained_gatts_register_cb(struct ble_gatt_register_ctxt *ctxt, void *arg)
{
    if (s_prev_gatts_register_cb) {
        s_prev_gatts_register_cb(ctxt, arg);
    }
    if (!ctxt) return;
    if (ctxt->op == BLE_GATT_REGISTER_OP_CHR && ctxt->chr.chr_def) {
        uint16_t uuid16 = ble_uuid_u16(ctxt->chr.chr_def->uuid);
        if (uuid16 == HID_UUID16_BOOT_KBD_INP) {
            taskENTER_CRITICAL(&s_mux);
            s_kbd_boot_handle = ctxt->chr.val_handle;
            taskEXIT_CRITICAL(&s_mux);
        }
    } else if (ctxt->op == BLE_GATT_REGISTER_OP_DSC && ctxt->dsc.dsc_def) {
        uint16_t uuid16 = ble_uuid_u16(ctxt->dsc.dsc_def->uuid);
        if (uuid16 == HID_UUID16_DSC_RPT_REF && ctxt->dsc.dsc_def->arg) {
            struct os_mbuf *om = NULL;
            if (ble_att_svr_read_local(ctxt->dsc.handle, &om) == 0 && om != NULL) {
                uint16_t report_info = 0;
                if (ble_hs_mbuf_to_flat(om, &report_info, sizeof(report_info), NULL) == 0) {
                    uint8_t report_id = (uint8_t)(report_info & 0x00FF);
                    uint8_t report_type = (uint8_t)((report_info & 0xFF00) >> 8);
                    if (report_id == HID_REPORT_ID_KEYBOARD && report_type == HID_REPORT_TYPE_INPUT) {
                        uint16_t val_handle = *(const uint16_t *)ctxt->dsc.dsc_def->arg;
                        taskENTER_CRITICAL(&s_mux);
                        s_kbd_report_handle = val_handle;
                        taskEXIT_CRITICAL(&s_mux);
                        ESP_LOGI(TAG, "registered keyboard report input handle=%u", (unsigned)val_handle);
                    }
                }
                os_mbuf_free_chain(om);
            }
        }
    }
}

static int gap_event_cb(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT: {
        if (event->connect.status != 0) {
            ESP_LOGW(TAG, "connect failed status=%d, retrying adv", event->connect.status);
            schedule_adv_retry();
            break;
        }
        uint16_t h = event->connect.conn_handle;
        bool enc, auth, bonded;
        query_live_sec(h, &enc, &auth, &bonded);

        stop_link_timers();
        if (s_adv_retry_timer) esp_timer_stop(s_adv_retry_timer);

        taskENTER_CRITICAL(&s_mux);
        reset_link_locked();
        s_advertising = false;
        s_connected = true;
        s_conn_handle = h;
        s_encrypted = enc;
        s_authenticated = auth;
        s_bonded_link = bonded;
        taskEXIT_CRITICAL(&s_mux);

        if (enc && auth) {
            taskENTER_CRITICAL(&s_mux);
            if (s_conn_handle == h) s_conn_params_requested = true;
            taskEXIT_CRITICAL(&s_mux);
            request_ios_conn_params(h);
        } else {
            if (s_sec_retry_timer) esp_timer_start_once(s_sec_retry_timer, SEC_INITIATE_DELAY_US);
            if (s_unenc_wd_timer) {
                int64_t wd = (get_bond_count() > 0) ? UNENC_WD_BONDED_US : UNENC_WD_PAIRING_US;
                esp_timer_start_once(s_unenc_wd_timer, wd);
            }
        }
        ESP_LOGI(TAG, "GAP connected handle=%u enc=%d auth=%d bonded=%d",
                 (unsigned)h, enc ? 1 : 0, auth ? 1 : 0, bonded ? 1 : 0);
        sync_led_state();
        break;
    }

    case BLE_GAP_EVENT_PASSKEY_ACTION: {
        bool allow = false;
        bool configured = false;
        uint32_t pk = 0;
        taskENTER_CRITICAL(&s_mux);
        allow = ble_policy_allow_passkey_inject(s_pairing_window);
        configured = s_passkey_configured;
        pk = s_passkey_num;
        taskEXIT_CRITICAL(&s_mux);

        if (!allow || !configured) {
            ESP_LOGW(TAG, "rejected passkey pairing (window=%d configured=%d); terminating handle=%u",
                     allow ? 1 : 0, configured ? 1 : 0, (unsigned)event->passkey.conn_handle);
            ble_gap_terminate(event->passkey.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
            break;
        }
        if (event->passkey.params.action == BLE_SM_IOACT_DISP) {
            struct ble_sm_io pkey = {0};
            pkey.action = BLE_SM_IOACT_DISP;
            pkey.passkey = pk;
            int rc = ble_sm_inject_io(event->passkey.conn_handle, &pkey);
            ESP_LOGI(TAG, "injected 6-digit MITM passkey (rc=%d)", rc);
        }
        break;
    }

    case BLE_GAP_EVENT_ENC_CHANGE: {
        uint16_t h = event->enc_change.conn_handle;
        struct ble_gap_conn_desc desc;
        bool found = (ble_gap_conn_find(h, &desc) == 0);
        bool enc = found && (desc.sec_state.encrypted != 0);
        bool auth = found && (desc.sec_state.authenticated != 0);
        bool bonded = found && (desc.sec_state.bonded != 0);

        bool pairing = false;
        taskENTER_CRITICAL(&s_mux);
        pairing = s_pairing_window;
        taskEXIT_CRITICAL(&s_mux);

        ESP_LOGI(TAG, "enc change handle=%u status=%d enc=%d auth=%d bonded=%d pairing=%d",
                 (unsigned)h, event->enc_change.status, enc ? 1 : 0, auth ? 1 : 0,
                 bonded ? 1 : 0, pairing ? 1 : 0);

        if (enc) {
            ble_addr_t expected_peers[1];
            int num_peers = 0;
            bool has_expected = (ble_store_util_bonded_peers(expected_peers, &num_peers, 1) == 0 && num_peers == 1);
            bool peer_ok = ble_policy_verify_encrypted_peer(
                pairing, enc, auth, bonded,
                has_expected,
                desc.peer_id_addr.type, desc.peer_id_addr.val,
                has_expected ? expected_peers[0].type : 0,
                has_expected ? expected_peers[0].val : NULL);

            if (!peer_ok) {
                ESP_LOGW(TAG, "post-enc 1:1 security verification failed (auth=%d bonded=%d); terminating handle=%u",
                         auth ? 1 : 0, bonded ? 1 : 0, (unsigned)h);
                ble_gap_terminate(h, BLE_ERR_REM_USER_CONN_TERM);
                break;
            }

            bool need_params = false;
            taskENTER_CRITICAL(&s_mux);
            if (h == s_conn_handle) {
                s_encrypted = true;
                s_authenticated = true;
                s_bonded_link = true;
                if (!s_conn_params_requested) {
                    s_conn_params_requested = true;
                    need_params = true;
                }
            }
            taskEXIT_CRITICAL(&s_mux);

            stop_link_timers();
            if (need_params) request_ios_conn_params(h);
            maybe_complete_pairing_notification();
        }
        sync_led_state();
        break;
    }

    case BLE_GAP_EVENT_CONN_UPDATE: {
        struct ble_gap_conn_desc desc;
        if (ble_gap_conn_find(event->conn_update.conn_handle, &desc) == 0) {
            ESP_LOGI(TAG, "conn update status=%d itvl=%u latency=%u timeout=%u",
                     event->conn_update.status,
                     (unsigned)desc.conn_itvl,
                     (unsigned)desc.conn_latency,
                     (unsigned)desc.supervision_timeout);
        } else {
            ESP_LOGI(TAG, "conn update status=%d", event->conn_update.status);
        }
        break;
    }

    case BLE_GAP_EVENT_SUBSCRIBE: {
        uint16_t h = event->subscribe.attr_handle;
        bool notify = (event->subscribe.cur_notify != 0);
        bool enc, auth, bonded;
        query_live_sec(event->subscribe.conn_handle, &enc, &auth, &bonded);

        taskENTER_CRITICAL(&s_mux);
        if (event->subscribe.conn_handle == s_conn_handle) {
            if (enc) s_encrypted = true;
            if (auth) s_authenticated = true;
            if (bonded) s_bonded_link = true;
            if (s_kbd_report_handle != 0 && h == s_kbd_report_handle) {
                s_kbd_report_subscribed = notify;
            } else if (s_kbd_boot_handle != 0 && h == s_kbd_boot_handle) {
                s_kbd_boot_subscribed = notify;
            }
        }
        taskEXIT_CRITICAL(&s_mux);

        ESP_LOGI(TAG, "subscribe attr=%u notify=%d enc=%d auth=%d",
                 (unsigned)h, notify ? 1 : 0, enc ? 1 : 0, auth ? 1 : 0);
        maybe_complete_pairing_notification();
        sync_led_state();
        break;
    }

    case BLE_GAP_EVENT_DISCONNECT:
        stop_link_timers();
        taskENTER_CRITICAL(&s_mux);
        reset_link_locked();
        taskEXIT_CRITICAL(&s_mux);
        ESP_LOGI(TAG, "GAP disconnected reason=0x%02X", (unsigned)event->disconnect.reason);
        start_advertising_internal();
        sync_led_state();
        break;

    case BLE_GAP_EVENT_ADV_COMPLETE:
        taskENTER_CRITICAL(&s_mux);
        s_advertising = false;
        taskEXIT_CRITICAL(&s_mux);
        schedule_adv_retry();
        break;

    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        bool allow = false;
        taskENTER_CRITICAL(&s_mux);
        allow = ble_policy_allow_repeat_pairing(s_pairing_window);
        taskEXIT_CRITICAL(&s_mux);
        if (!allow) {
            ESP_LOGW(TAG, "rejected repeat pairing outside PAIRING_WINDOW");
            return BLE_GAP_REPEAT_PAIRING_IGNORE;
        }
        struct ble_gap_conn_desc desc;
        if (ble_gap_conn_find(event->repeat_pairing.conn_handle, &desc) == 0) {
            ble_store_util_delete_peer(&desc.peer_id_addr);
        }
        return BLE_GAP_REPEAT_PAIRING_RETRY;
    }

    default:
        break;
    }
    return 0;
}

static void on_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc != 0) {
        ESP_LOGE(TAG, "ensure_addr failed: %d", rc);
        return;
    }
    /* Use stable Public Identity Address (privacy=0) matching proven iOS BLE HID reconnection
     * behavior so 900s local RPA rotation never breaks bonded iPhone background reconnect. */
    rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "infer_auto failed: %d", rc);
        return;
    }
    ESP_LOGI(TAG, "NimBLE synced (own_addr_type=%u bonds=%u)",
             (unsigned)s_own_addr_type, (unsigned)get_bond_count());
    s_synced = true;
    start_advertising_internal();
}

static void on_reset(int reason)
{
    ESP_LOGW(TAG, "NimBLE host reset reason=%d", reason);
    s_synced = false;
    stop_link_timers();
    taskENTER_CRITICAL(&s_mux);
    reset_link_locked();
    s_advertising = false;
    taskEXIT_CRITICAL(&s_mux);
    sync_led_state();
}

static void hidd_event_cb(void *handler_args, esp_event_base_t base, int32_t id, void *event_data)
{
    (void)handler_args;
    (void)base;
    if ((esp_hidd_event_t)id == ESP_HIDD_PROTOCOL_MODE_EVENT && event_data) {
        const esp_hidd_event_data_t *p = (const esp_hidd_event_data_t *)event_data;
        taskENTER_CRITICAL(&s_mux);
        s_protocol_mode = p->protocol_mode.protocol_mode;
        taskEXIT_CRITICAL(&s_mux);
    }
}

static void host_task(void *arg)
{
    (void)arg;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

esp_err_t ble_hid_update_config(const char *ble_name, const char *passkey6)
{
    if (passkey6 && passkey6[0] != '\0' && !iosbk_validate_ble_passkey(passkey6)) {
        return ESP_ERR_INVALID_ARG;
    }

    taskENTER_CRITICAL(&s_mux);
    if (ble_name && ble_name[0] != '\0') {
        strncpy(s_ble_name, ble_name, IOSBK_BLE_NAME_MAX);
        s_ble_name[IOSBK_BLE_NAME_MAX] = '\0';
    }
    if (passkey6 && iosbk_validate_ble_passkey(passkey6)) {
        s_passkey_num = (uint32_t)strtoul(passkey6, NULL, 10);
        s_passkey_configured = true;
    }
    taskEXIT_CRITICAL(&s_mux);

    if (s_started && ble_name && ble_name[0] != '\0') {
        ble_svc_gap_device_name_set(s_ble_name);
    }
    return ESP_OK;
}

esp_err_t ble_hid_start(const char *ble_name, const char *passkey6)
{
    if (!iosbk_validate_ble_passkey(passkey6)) {
        ESP_LOGE(TAG, "refusing to start BLE HID without a valid provisioned 6-digit passkey");
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t uerr = ble_hid_update_config(ble_name, passkey6);
    if (uerr != ESP_OK) {
        return uerr;
    }
    if (s_started) {
        return ESP_OK;
    }

    const esp_timer_create_args_t t1 = { .callback = adv_retry_cb, .name = "ble_adv_retry" };
    const esp_timer_create_args_t t2 = { .callback = sec_retry_cb, .name = "ble_sec_retry" };
    const esp_timer_create_args_t t3 = { .callback = unenc_wd_cb, .name = "ble_unenc_wd" };
    const esp_timer_create_args_t t4 = { .callback = pair_timeout_cb, .name = "ble_pair_to" };
    if (esp_timer_create(&t1, &s_adv_retry_timer) != ESP_OK ||
        esp_timer_create(&t2, &s_sec_retry_timer) != ESP_OK ||
        esp_timer_create(&t3, &s_unenc_wd_timer) != ESP_OK ||
        esp_timer_create(&t4, &s_pair_timeout_timer) != ESP_OK) {
        return ESP_ERR_NO_MEM;
    }

    esp_err_t err = nimble_port_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nimble_port_init failed: %s", esp_err_to_name(err));
        return err;
    }

    /* Hard Requirement: LE SC + MITM 6-digit Display-Only Passkey + 1:1 Bonding */
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_DISP_ONLY;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 1;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;

    esp_hid_raw_report_map_t report_maps[] = {
        { .data = iosbk_hid_report_map, .len = (uint16_t)iosbk_hid_report_map_len },
    };
    esp_hid_device_config_t hcfg = {
        .vendor_id = UNLOCKER_VID,
        .product_id = UNLOCKER_PID,
        .version = UNLOCKER_VERSION,
        .device_name = s_ble_name,
        .manufacturer_name = "iosbackup",
        .serial_number = "iosbk-unlocker",
        .report_maps = report_maps,
        .report_maps_len = 1,
    };

    err = esp_hidd_dev_init(&hcfg, ESP_HID_TRANSPORT_BLE, hidd_event_cb, &s_dev);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_hidd_dev_init failed: %s", esp_err_to_name(err));
        return err;
    }

    s_prev_gatts_register_cb = ble_hs_cfg.gatts_register_cb;
    ble_hs_cfg.gatts_register_cb = chained_gatts_register_cb;

    esp_hidd_dev_battery_set(s_dev, 100);
    ble_svc_gap_device_name_set(s_ble_name);
    ble_svc_gap_device_appearance_set(APPEARANCE_HID_KEYBOARD);

    ble_store_config_init();
    nimble_port_freertos_init(host_task);
    s_started = true;
    ESP_LOGI(TAG, "NimBLE HOGP Keyboard started (1:1 LE SC + MITM, name=\"%s\")", s_ble_name);
    return ESP_OK;
}

esp_err_t ble_hid_clear_bonds(void)
{
    if (!s_started) return ESP_OK;
    uint16_t active = BLE_HS_CONN_HANDLE_NONE;
    stop_link_timers();
    taskENTER_CRITICAL(&s_mux);
    if (s_connected) active = s_conn_handle;
    s_conn_epoch++;
    if (s_conn_epoch == 0) s_conn_epoch = 1;
    taskEXIT_CRITICAL(&s_mux);

    if (active != BLE_HS_CONN_HANDLE_NONE) {
        ble_gap_terminate(active, BLE_ERR_REM_USER_CONN_TERM);
    }
    int rc = ble_store_clear();
    ESP_LOGI(TAG, "cleared BLE bonds (rc=%d)", rc);
    return rc == 0 ? ESP_OK : ESP_FAIL;
}

esp_err_t ble_hid_open_pairing_window(uint32_t duration_sec)
{
    if (!s_started || !s_passkey_configured) return ESP_ERR_INVALID_STATE;
    if (duration_sec < 60) duration_sec = 60;
    if (duration_sec > 120) duration_sec = 120;

    /* Wait briefly if NimBLE host sync is still finishing right after provision.apply */
    for (int i = 0; i < 20 && !s_synced; i++) {
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    if (!s_synced) {
        ESP_LOGE(TAG, "NimBLE host not synced; cannot open pairing window");
        return ESP_ERR_INVALID_STATE;
    }

    /* Clear previous bond to enforce strict 1:1 pairing. Does NOT clear fuse_locked! */
    esp_err_t cerr = ble_hid_clear_bonds();
    if (cerr != ESP_OK) {
        ESP_LOGE(TAG, "ble_hid_clear_bonds failed before pairing window");
        return cerr;
    }
    vTaskDelay(pdMS_TO_TICKS(150));

    taskENTER_CRITICAL(&s_mux);
    s_pairing_window = true;
    s_notified_bonded = false;
    char name_copy[IOSBK_BLE_NAME_MAX + 1];
    strncpy(name_copy, s_ble_name, sizeof(name_copy) - 1);
    name_copy[sizeof(name_copy) - 1] = '\0';
    taskEXIT_CRITICAL(&s_mux);

    esp_err_t aerr = start_advertising_internal();
    if (aerr != ESP_OK) {
        taskENTER_CRITICAL(&s_mux);
        s_pairing_window = false;
        taskEXIT_CRITICAL(&s_mux);
        sync_led_state();
        return aerr;
    }

    if (s_pair_timeout_timer) {
        esp_timer_stop(s_pair_timeout_timer);
        esp_timer_start_once(s_pair_timeout_timer, (int64_t)duration_sec * 1000000LL);
    }

    app_notify_ble_advertising("pairing", name_copy, duration_sec);
    sync_led_state();
    return ESP_OK;
}

void ble_hid_get_status(ble_hid_status_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!s_started) return;

    uint16_t h;
    bool sub;
    taskENTER_CRITICAL(&s_mux);
    out->initialized = s_started;
    out->advertising = s_advertising;
    out->pairing_window = s_pairing_window;
    out->connected = s_connected;
    h = s_conn_handle;
    sub = active_kbd_subscribed_locked();
    out->conn_epoch = s_conn_epoch;
    taskEXIT_CRITICAL(&s_mux);

    out->bond_count = get_bond_count();
    out->bonded = (out->bond_count > 0);
    if (out->connected && h != BLE_HS_CONN_HANDLE_NONE) {
        bool enc, auth, bnd;
        query_live_sec(h, &enc, &auth, &bnd);
        out->encrypted = enc;
        out->authenticated = auth;
        out->hid_subscribed = sub;
        out->keyboard_ready = (enc && auth && bnd && sub);
    }
}

bool ble_hid_wait_ready(uint32_t timeout_ms)
{
    if (!s_started) return false;
    ble_hid_status_t st;
    ble_hid_get_status(&st);
    if (st.keyboard_ready) return true;
    if (!st.bonded) return false;

    /* Boost fast allowlist advertising while waiting up to timeout_ms for iPhone to reconnect. */
    if (!st.connected) {
        taskENTER_CRITICAL(&s_mux);
        s_fast_reconnect = true;
        taskEXIT_CRITICAL(&s_mux);
        start_advertising_internal();
    }

    int64_t deadline = esp_timer_get_time() + (int64_t)timeout_ms * 1000LL;
    bool ready = false;
    while (esp_timer_get_time() < deadline) {
        vTaskDelay(pdMS_TO_TICKS(50));
        ble_hid_get_status(&st);
        if (st.keyboard_ready) {
            ready = true;
            break;
        }
    }

    taskENTER_CRITICAL(&s_mux);
    s_fast_reconnect = false;
    taskEXIT_CRITICAL(&s_mux);
    if (!ready && !st.connected) {
        start_advertising_internal();
    }
    return ready;
}

static bool send_kbd_report(uint8_t mod, uint8_t usage, uint32_t expected_epoch)
{
    ble_hid_status_t st;
    ble_hid_get_status(&st);
    if (!st.keyboard_ready || st.conn_epoch != expected_epoch || !s_dev) {
        return false;
    }
    uint8_t report[8] = { mod, 0, usage, 0, 0, 0, 0, 0 };
    return esp_hidd_dev_input_set(s_dev, 0, HID_REPORT_ID_KEYBOARD, report, sizeof(report)) == ESP_OK;
}

bool ble_hid_type_passcode(const char *passcode, size_t len,
                           iosbk_passcode_mode_t mode,
                           uint16_t wake_settle_ms)
{
    ble_hid_status_t st;
    ble_hid_get_status(&st);
    if (!st.keyboard_ready || !passcode || len == 0) return false;
    uint32_t epoch = st.conn_epoch;

    /* 1. Null Report + wake settle delay (prevents first-key loss after BLE idle). */
    if (!send_kbd_report(0, 0, epoch)) return false;
    if (wake_settle_ms < 50) wake_settle_ms = 50;
    if (wake_settle_ms > 2000) wake_settle_ms = 2000;
    vTaskDelay(pdMS_TO_TICKS(wake_settle_ms));

    /* 2. Type each character at deterministic 35ms press / 65ms release gap. */
    for (size_t i = 0; i < len; i++) {
        uint8_t mod = 0, usage = 0;
        if (!hid_keymap_lookup(passcode[i], &mod, &usage)) {
            (void)send_kbd_report(0, 0, epoch);
            return false;
        }
        if (!send_kbd_report(mod, usage, epoch)) return false;
        vTaskDelay(pdMS_TO_TICKS(IOSBK_KEY_PRESS_MS));
        if (!send_kbd_report(0, 0, epoch)) return false;
        vTaskDelay(pdMS_TO_TICKS(IOSBK_KEY_GAP_MS));
    }

    /* 3. Enter key ONLY for numeric_custom / alphanumeric (NEVER for numeric_4 / numeric_6). */
    if (hid_keymap_needs_enter(mode)) {
        if (!send_kbd_report(0, HID_KEY_RETURN, epoch)) return false;
        vTaskDelay(pdMS_TO_TICKS(IOSBK_KEY_PRESS_MS));
        if (!send_kbd_report(0, 0, epoch)) return false;
        vTaskDelay(pdMS_TO_TICKS(IOSBK_KEY_GAP_MS));
    }

    return true;
}
