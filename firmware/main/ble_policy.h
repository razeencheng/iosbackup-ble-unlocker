#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool should_advertise;
    bool discoverable;   /* true => BLE_GAP_DISC_MODE_GEN; false => BLE_GAP_DISC_MODE_NON */
    bool include_name;   /* true => expose ble_name in scan response; false => stealth empty rsp */
    bool use_whitelist;  /* always false on ESP32-C3 so iOS 15-min rotated RPAs are never dropped at LL */
} ble_adv_policy_t;

ble_adv_policy_t ble_policy_select_adv(bool pairing_window, uint8_t bond_count);

bool ble_policy_allow_passkey_inject(bool pairing_window);
bool ble_policy_allow_repeat_pairing(bool pairing_window);

/*
 * Verify peer after BLE_GAP_EVENT_ENC_CHANGE completes (once LL_ENC_REQ succeeds and
 * peer_id_addr is resolved). Never called before encryption on raw unresolved RPA.
 */
bool ble_policy_verify_encrypted_peer(bool pairing_window,
                                      bool encrypted,
                                      bool authenticated,
                                      bool bonded,
                                      bool has_expected_peer,
                                      uint8_t peer_id_type,
                                      const uint8_t peer_id_val[6],
                                      uint8_t expected_type,
                                      const uint8_t expected_val[6]);
