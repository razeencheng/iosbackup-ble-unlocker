# Raspberry Pi Pico W / Pico 2 W (BTstack) Design Reference

English · [简体中文](README.zh-CN.md)

> **Note:** This document is a conceptual Protocol v1 implementation outline for RP2040/RP2350 hardware, not a prebuilt firmware project.

This reference outlines how to adapt a Raspberry Pi Pico W / Pico 2 W (BTstack HOGP + lwIP + mbedTLS) to the hardware-agnostic **iosbackup Auto-Authorization Protocol v1**.

## Required Security Invariants

1. **Split-Knowledge AES-256-GCM**: Store only `Share_A`, `salt`, `nonce`, 64-byte `ciphertext`, 16-byte `tag`, and `K_hmac` in protected Flash (on Pico 2 / RP2350, encrypt with an OTP-locked key). Never store `Share_B`.
2. **2-Strike Hardware Fuse**: Reserve the final 4 KiB Flash sector for the 52-byte CRC32 `fuse_record_t`. Erase + program + verify `fail_count += 1` (setting `latched = 1` at `>= 2`) **before** sending the first BTstack `hids_device_send_input_report()`.
3. **Challenge-Nonce Replay Guard**: Maintain a 4-slot RAM ring buffer timed by `time_us_64()` (15s TTL, zero Flash wear, zero NTP dependency).
4. **BLE Security**: Configure BTstack SM with `SM_AUTHREQ_SECURE_CONNECTION | SM_AUTHREQ_MITM_PROTECTION | SM_AUTHREQ_BONDING` and `IO_CAPABILITY_DISPLAY_ONLY` (6-digit static passkey), single bond, and Keyboard-only Report Descriptor (Report ID `0x01`).
5. **Licensing Note**: BlueKitchen BTstack is free for Raspberry Pi / non-commercial use; verify licensing terms before commercial redistribution.
