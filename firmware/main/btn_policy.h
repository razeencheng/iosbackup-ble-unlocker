#pragma once

#include <stdint.h>

/*
 * Ergonomic physical BOOT button thresholds (50ms debounce):
 *  -  50ms .. 1499ms (< 1.5s) : Status echo (serial summary + 1 LED blink)
 *  - 1500ms .. 2499ms         : 1.0s anti-accidental dead zone (no-op)
 *  - 2500ms .. 5999ms         : Reset 2-strike fuse + open 120s serial write gate (3.5s wide window!)
 *  - 6000ms .. 9999ms         : Clear old BLE bond + open 60s BLE pairing window (NEVER clears fuse_locked)
 *  - >= 10000ms               : Factory wipe NVS (preserves eFuse HMAC_UP) + reboot
 */
#define IOSBK_BTN_SHORT_MIN_MS     50LL
#define IOSBK_BTN_SHORT_MAX_MS     1499LL
#define IOSBK_BTN_FUSE_RESET_MS    2500LL
#define IOSBK_BTN_BLE_PAIR_MS      6000LL
#define IOSBK_BTN_FACTORY_WIPE_MS  10000LL

typedef enum {
    BTN_ACTION_NONE = 0,
    BTN_ACTION_STATUS_ECHO,
    BTN_ACTION_FUSE_RESET,
    BTN_ACTION_BLE_PAIR,
    BTN_ACTION_FACTORY_WIPE,
} btn_action_t;

typedef enum {
    BTN_PREVIEW_HOLDING = 0,     /* Solid LED before 2.5s */
    BTN_PREVIEW_FUSE_RESET,      /* 4Hz steady blink at 2.5s..5.99s */
    BTN_PREVIEW_BLE_PAIR,        /* Double-pulse blink at 6.0s..9.99s */
    BTN_PREVIEW_FACTORY_WIPE,    /* 10Hz rapid blink at >= 10.0s */
} btn_preview_t;

btn_preview_t btn_policy_hold_preview(int64_t held_ms);
btn_action_t btn_policy_classify_release(int64_t held_ms);
