#include "btn_policy.h"

btn_preview_t btn_policy_hold_preview(int64_t held_ms)
{
    if (held_ms >= IOSBK_BTN_FACTORY_WIPE_MS) {
        return BTN_PREVIEW_FACTORY_WIPE;
    }
    if (held_ms >= IOSBK_BTN_BLE_PAIR_MS) {
        return BTN_PREVIEW_BLE_PAIR;
    }
    if (held_ms >= IOSBK_BTN_FUSE_RESET_MS) {
        return BTN_PREVIEW_FUSE_RESET;
    }
    return BTN_PREVIEW_HOLDING;
}

btn_action_t btn_policy_classify_release(int64_t held_ms)
{
    if (held_ms >= IOSBK_BTN_FACTORY_WIPE_MS) {
        return BTN_ACTION_FACTORY_WIPE;
    }
    if (held_ms >= IOSBK_BTN_BLE_PAIR_MS) {
        return BTN_ACTION_BLE_PAIR;
    }
    if (held_ms >= IOSBK_BTN_FUSE_RESET_MS) {
        return BTN_ACTION_FUSE_RESET;
    }
    if (held_ms >= IOSBK_BTN_SHORT_MIN_MS && held_ms <= IOSBK_BTN_SHORT_MAX_MS) {
        return BTN_ACTION_STATUS_ECHO;
    }
    return BTN_ACTION_NONE;
}
