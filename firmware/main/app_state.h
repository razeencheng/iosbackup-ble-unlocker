#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "app_types.h"
#include "fuse_nvs.h"

/* Central runtime state & cross-module callbacks (owned by main.c). */

const char *app_fw_version(void);
bool app_is_provisioned(void);
bool app_is_rf_active(void);
bool app_is_wifi_connected(void);
bool app_is_https_ready(void);
void app_get_ip_str(char out[16]);

bool app_get_cfg_snapshot(prov_cfg_blob_t *out);
bool app_get_sec_snapshot(prov_sec_blob_t *out, uint8_t *hmac_sec, size_t *hmac_sec_len);

fuse_state_t *app_get_fuse_state(void);
challenge_store_t *app_get_challenge_store(void);
serial_gate_t *app_get_serial_gate(void);

/* Short-lived RAM state snapshot mutex (NEVER held across BLE wait / I/O). */
bool app_lock_state(uint32_t timeout_ms);
void app_unlock_state(void);

/* Unified operation mutex serializing unlock, confirmed, fuse reset, provision, factory wipe. */
bool app_try_lock_op(void);
bool app_lock_op(uint32_t timeout_ms);
void app_unlock_op(void);

/* Compute unified LED mode from fuse/provision/Wi-Fi/HTTPS/BLE snapshot. */
void app_sync_led_state(void);

/* Lifecycle actions triggered by serial_prov / btn_led */
esp_err_t app_apply_provision_async(const prov_cfg_blob_t *cfg,
                                    const prov_sec_blob_t *sec,
                                    const char *wifi_pass);
esp_err_t app_start_ble_pair_window(uint32_t duration_sec);
esp_err_t app_physical_fuse_reset(void);
esp_err_t app_factory_wipe_sync(void);
esp_err_t app_factory_wipe_and_reboot(void);
void app_open_physical_serial_gate(uint32_t duration_sec);
void app_notify_ble_bonded_ready(void);
void app_notify_ble_pair_timeout(void);
void app_notify_ble_advertising(const char *mode, const char *ble_name, uint32_t timeout_sec);
void app_log_status_echo(void);
