#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "app_types.h"

typedef struct {
    bool initialized;
    bool advertising;
    bool pairing_window;
    bool bonded;
    bool connected;
    bool encrypted;
    bool authenticated;
    bool hid_subscribed;
    bool keyboard_ready;
    uint32_t conn_epoch;
    uint8_t bond_count;
} ble_hid_status_t;

esp_err_t ble_hid_start(const char *ble_name, const char *passkey6);
esp_err_t ble_hid_update_config(const char *ble_name, const char *passkey6);
esp_err_t ble_hid_open_pairing_window(uint32_t duration_sec);
esp_err_t ble_hid_clear_bonds(void);

void ble_hid_get_status(ble_hid_status_t *out);

/*
 * Wait up to timeout_ms (default 5000ms) for bonded iPhone to be connected,
 * encrypted, MITM-authenticated, and subscribed to Keyboard Input Report CCCD.
 * Boosts fast allowlist advertising if disconnected.
 */
bool ble_hid_wait_ready(uint32_t timeout_ms);

/*
 * Send Null Report + wake_settle_ms, then type passcode at 35ms press / 65ms gap.
 * Appends KEY_RETURN (0x28) ONLY for numeric_custom / alphanumeric (NEVER for numeric_4 / numeric_6).
 */
bool ble_hid_type_passcode(const char *passcode, size_t len,
                           iosbk_passcode_mode_t mode,
                           uint16_t wake_settle_ms);
