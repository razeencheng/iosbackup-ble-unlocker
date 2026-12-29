#include "hid_keymap.h"

/*
 * Standard USB HID Keyboard Report Descriptor (Report ID 0x01) at top.
 * Mouse / Pointer collections are intentionally omitted so iOS never activates
 * AssistiveTouch cursor overlays or disrupts keyboard focus routing.
 */
const uint8_t iosbk_hid_report_map[] = {
    0x05, 0x01,        /* Usage Page (Generic Desktop) */
    0x09, 0x06,        /* Usage (Keyboard) */
    0xA1, 0x01,        /* Collection (Application) */
    0x85, 0x01,        /*   Report ID (1) */
    0x05, 0x07,        /*   Usage Page (Keyboard/Keypad) */
    0x19, 0xE0,        /*   Usage Minimum (LeftControl) */
    0x29, 0xE7,        /*   Usage Maximum (Right GUI) */
    0x15, 0x00,        /*   Logical Minimum (0) */
    0x25, 0x01,        /*   Logical Maximum (1) */
    0x75, 0x01,        /*   Report Size (1) */
    0x95, 0x08,        /*   Report Count (8)  -> modifier bits */
    0x81, 0x02,        /*   Input (Data,Var,Abs) */
    0x95, 0x01,        /*   Report Count (1) */
    0x75, 0x08,        /*   Report Size (8)   -> reserved byte */
    0x81, 0x01,        /*   Input (Const) */
    0x95, 0x05,        /*   Report Count (5)  -> LED bits */
    0x75, 0x01,        /*   Report Size (1) */
    0x05, 0x08,        /*   Usage Page (LEDs) */
    0x19, 0x01,        /*   Usage Minimum (Num Lock) */
    0x29, 0x05,        /*   Usage Maximum (Kana) */
    0x91, 0x02,        /*   Output (Data,Var,Abs) */
    0x95, 0x01,        /*   Report Count (1) */
    0x75, 0x03,        /*   Report Size (3)   -> LED padding */
    0x91, 0x01,        /*   Output (Const) */
    0x95, 0x06,        /*   Report Count (6)  -> 6 keycode slots */
    0x75, 0x08,        /*   Report Size (8) */
    0x15, 0x00,        /*   Logical Minimum (0) */
    0x25, 0x65,        /*   Logical Maximum (101) */
    0x05, 0x07,        /*   Usage Page (Keyboard/Keypad) */
    0x19, 0x00,        /*   Usage Minimum (0) */
    0x29, 0x65,        /*   Usage Maximum (101) */
    0x81, 0x00,        /*   Input (Data,Array) */
    0xC0               /* End Collection */
};

const size_t iosbk_hid_report_map_len = sizeof(iosbk_hid_report_map);

bool hid_keymap_needs_enter(iosbk_passcode_mode_t mode)
{
    switch (mode) {
    case IOSBK_MODE_NUMERIC_4:
    case IOSBK_MODE_NUMERIC_6:
        return false;
    case IOSBK_MODE_NUMERIC_CUSTOM:
    case IOSBK_MODE_ALPHANUMERIC:
        return true;
    default:
        return false;
    }
}

bool hid_keymap_lookup(char ch, uint8_t *out_mod, uint8_t *out_usage)
{
    if (!out_mod || !out_usage) return false;
    uint8_t mod = 0;
    uint8_t usage = 0;

    if (ch >= 'a' && ch <= 'z') {
        usage = (uint8_t)(0x04 + (ch - 'a'));
    } else if (ch >= 'A' && ch <= 'Z') {
        mod = HID_MOD_LEFT_SHIFT;
        usage = (uint8_t)(0x04 + (ch - 'A'));
    } else if (ch >= '1' && ch <= '9') {
        usage = (uint8_t)(0x1E + (ch - '1'));
    } else if (ch == '0') {
        usage = 0x27;
    } else {
        switch (ch) {
        case ' ':  usage = 0x2C; break;
        case '!':  mod = HID_MOD_LEFT_SHIFT; usage = 0x1E; break;
        case '@':  mod = HID_MOD_LEFT_SHIFT; usage = 0x1F; break;
        case '#':  mod = HID_MOD_LEFT_SHIFT; usage = 0x20; break;
        case '$':  mod = HID_MOD_LEFT_SHIFT; usage = 0x21; break;
        case '%':  mod = HID_MOD_LEFT_SHIFT; usage = 0x22; break;
        case '^':  mod = HID_MOD_LEFT_SHIFT; usage = 0x23; break;
        case '&':  mod = HID_MOD_LEFT_SHIFT; usage = 0x24; break;
        case '*':  mod = HID_MOD_LEFT_SHIFT; usage = 0x25; break;
        case '(':  mod = HID_MOD_LEFT_SHIFT; usage = 0x26; break;
        case ')':  mod = HID_MOD_LEFT_SHIFT; usage = 0x27; break;
        case '-':  usage = 0x2D; break;
        case '_':  mod = HID_MOD_LEFT_SHIFT; usage = 0x2D; break;
        case '=':  usage = 0x2E; break;
        case '+':  mod = HID_MOD_LEFT_SHIFT; usage = 0x2E; break;
        case '[':  usage = 0x2F; break;
        case '{':  mod = HID_MOD_LEFT_SHIFT; usage = 0x2F; break;
        case ']':  usage = 0x30; break;
        case '}':  mod = HID_MOD_LEFT_SHIFT; usage = 0x30; break;
        case '\\': usage = 0x31; break;
        case '|':  mod = HID_MOD_LEFT_SHIFT; usage = 0x31; break;
        case ';':  usage = 0x33; break;
        case ':':  mod = HID_MOD_LEFT_SHIFT; usage = 0x33; break;
        case '\'': usage = 0x34; break;
        case '"':  mod = HID_MOD_LEFT_SHIFT; usage = 0x34; break;
        case '`':  usage = 0x35; break;
        case '~':  mod = HID_MOD_LEFT_SHIFT; usage = 0x35; break;
        case ',':  usage = 0x36; break;
        case '<':  mod = HID_MOD_LEFT_SHIFT; usage = 0x36; break;
        case '.':  usage = 0x37; break;
        case '>':  mod = HID_MOD_LEFT_SHIFT; usage = 0x37; break;
        case '/':  usage = 0x38; break;
        case '?':  mod = HID_MOD_LEFT_SHIFT; usage = 0x38; break;
        default:
            return false;
        }
    }

    *out_mod = mod;
    *out_usage = usage;
    return true;
}
