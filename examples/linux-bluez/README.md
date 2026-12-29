# Standalone Linux / Raspberry Pi Zero 2 W (BlueZ HOGP) Design Reference

English · [简体中文](README.zh-CN.md)

> **Note:** This document is a conceptual Protocol v1 implementation outline for standalone Linux SBCs, not a prebuilt daemon.
>
> **Deployment Red Line:** Never run this receiver on the **same NAS / Docker host** as `iosbackup` — doing so places `Share_A` and `Share_B` inside the same trust boundary and defeats split-knowledge protection.
>
> **Why BLE HOGP instead of USB Gadget (`/dev/hidg0`)?** iOS USB Restricted Mode disables USB data 1 hour after locking, breaking overnight unattended backups. Use BlueZ GATT HID over BLE (`bluetoothd --noplugin=input,hog`) on a dedicated SBC instead.

## Required Implementation Steps

1. Run an HTTPS listener (ECDSA P-256, exporting its `sha256:<SPKI>` pin) implementing the 5 Protocol v1 endpoints (`GET /v1/status`, `POST /v1/auth/challenge`, `POST /v1/auth/unlock`, `POST /v1/auth/confirmed`, `POST /v1/auth/aborted`).
2. Before emitting keystrokes via BlueZ GATT HID notifications, atomically persist `fuse.json.tmp` → `fsync()` → `rename()` → `fuse.json` with `fail_count += 1` (setting `latched = true` at `>= 2`).
3. Immediately zeroize `Share_B`, `DEK`, and plaintext passcode buffers after sending keystrokes.
4. For `numeric_4` and `numeric_6`, **never** send `KEY_RETURN (0x28)`.
