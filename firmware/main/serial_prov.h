#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t serial_prov_init(void);

/* Thread-safe async event emitters (NDJSON lines locked against ESP_LOG interleaving). */
void serial_prov_emit_wifi_state(bool connected, const char *ip, bool https_ready);
void serial_prov_emit_ble_advertising(const char *mode, const char *ble_name, uint32_t timeout_sec);
void serial_prov_emit_ble_bonded(bool bonded, bool connected, bool encrypted,
                                 bool authenticated, bool hid_subscribed);
void serial_prov_emit_ble_pair_timeout(void);
