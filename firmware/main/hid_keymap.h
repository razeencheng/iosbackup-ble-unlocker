#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "app_types.h"

#define HID_REPORT_ID_KEYBOARD  0x01
#define HID_KEY_RETURN          0x28
#define HID_MOD_LEFT_SHIFT      0x02

/* Standard Keyboard ONLY HID Report Descriptor (Report ID 0x01, NO Mouse/Pointer). */
extern const uint8_t iosbk_hid_report_map[];
extern const size_t iosbk_hid_report_map_len;

/* Map printable ASCII (0x20..0x7E) to USB HID Keyboard modifier + usage ID. */
bool hid_keymap_lookup(char ch, uint8_t *out_mod, uint8_t *out_usage);

/* Returns false for numeric_4 and numeric_6 (NEVER send Enter); true for numeric_custom / alphanumeric. */
bool hid_keymap_needs_enter(iosbk_passcode_mode_t mode);
