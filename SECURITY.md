# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Use GitHub Private Vulnerability Reporting to submit a confidential report:
<https://github.com/razeencheng/iosbackup-ble-unlocker/security/advisories/new>

Include:
- Affected component (`firmware`, `web-provisioner`, or `cli/iosbk-provision`)
- Hardware target (ESP32-C3 / ESP32-S3) and firmware version
- Reproduction steps and impact assessment

Never attach real Wi-Fi passwords, iPhone lockscreen passcodes, raw UDIDs, or live Pairing Bundles (`share_b`, `hmac_secret`) to any report or issue.

## Security Model & Non-Goals

- **Split-knowledge protection**: The ESP32 companion stores `Share_A`, `salt`, `nonce`, 64-byte AES-256-GCM ciphertext, 16-byte tag, and `K_hmac` in NVS (optionally hardware-encrypted via one-time eFuse `HMAC_UP`). It never stores `Share_B`. `iosbackup` stores `Share_B` and `K_hmac`, and never receives the plaintext passcode or ciphertext.
- **Physical isolation requirement**: Keep the ESP32 companion physically separate from the NAS/host running `iosbackup`. Anyone who compromises **both** the NAS host (holding `Share_B` and `K_hmac`) and physical Flash contents of an unencrypted ESP32 board can reconstruct the passcode.
- **Physical BOOT button authority**: Holding physical `BOOT` (`2.5–5.9s` fuse reset / 120s serial write window, `6.0–9.9s` BLE re-pair, `>=10.0s` factory wipe) assumes physical access to the board is trusted.
- **Overnight unattended HID**: `numeric_4` and `numeric_6` modes never send `Enter` (`KEY_RETURN`). For `numeric_custom` and `alphanumeric` modes (which must append `Enter`), schedule backups strictly during overnight sleep hours.
