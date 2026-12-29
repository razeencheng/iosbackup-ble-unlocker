#include "ble_policy.h"

#include <string.h>

ble_adv_policy_t ble_policy_select_adv(bool pairing_window, uint8_t bond_count)
{
    ble_adv_policy_t p = {
        .should_advertise = false,
        .discoverable = false,
        .include_name = false,
        .use_whitelist = false,
    };

    if (pairing_window) {
        p.should_advertise = true;
        p.discoverable = true;
        p.include_name = true;
        p.use_whitelist = false;
        return p;
    }

    if (bond_count > 0) {
        /* BONDED_SILENT: non-discoverable & no name in scan response, but NO link-layer
         * whitelist filter so iOS 15-min rotated RPAs can always initiate LL_ENC_REQ. */
        p.should_advertise = true;
        p.discoverable = false;
        p.include_name = false;
        p.use_whitelist = false;
    }
    return p;
}

bool ble_policy_allow_passkey_inject(bool pairing_window)
{
    return pairing_window;
}

bool ble_policy_allow_repeat_pairing(bool pairing_window)
{
    return pairing_window;
}

bool ble_policy_verify_encrypted_peer(bool pairing_window,
                                      bool encrypted,
                                      bool authenticated,
                                      bool bonded,
                                      bool has_expected_peer,
                                      uint8_t peer_id_type,
                                      const uint8_t peer_id_val[6],
                                      uint8_t expected_type,
                                      const uint8_t expected_val[6])
{
    if (!encrypted || !authenticated || !bonded) {
        return false;
    }
    if (pairing_window) {
        return true;
    }
    if (!has_expected_peer || !peer_id_val || !expected_val) {
        return false;
    }
    return (peer_id_type == expected_type) && (memcmp(peer_id_val, expected_val, 6) == 0);
}
