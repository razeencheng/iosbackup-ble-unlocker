# Home Assistant Blind-Proxy Policy Gate (Design Reference)

English · [简体中文](README.zh-CN.md)

> **Note:** This document is a conceptual design outline for Protocol v1 integrators, not a runnable Home Assistant add-on.

Home Assistant can sit in front of a dedicated ESP32-C3/S3 Unlock Companion as a **blind conditional policy gate** (for example: allow overnight unlock only when your iPhone is charging and bedroom presence indicates sleep mode).

## Security Boundary

- **Never store `Share_A` or encrypted passcode ciphertext in Home Assistant** if Home Assistant runs on the same NAS or homelab host as `iosbackup`.
- Forward `POST /v1/auth/unlock` transparently (preserving `webhook-id`, `webhook-timestamp`, `webhook-signature`, `X-IOSBK-Protocol-Version`, `X-IOSBK-Auth-Share`, and raw request body bytes) to the physically isolated ESP32 board over pinned-SPKI HTTPS.
- When policy denies (for example, phone not charging or daytime awake), respond with `HTTP 409 Conflict` and `{"error_code":"quiet_hours"}` so `iosbackup` gracefully falls back to manual unlock without touching the hardware fuse.

## Conceptual Policy Rule

```yaml
# Conceptual Home Assistant webhook / reverse-proxy gate rule:
# Forward unlock requests ONLY when:
#   - sensor.iphone_battery_state == "Charging"
#   - input_boolean.sleep_mode == "on"
#   - local time between 02:30 and 05:30
# Otherwise respond HTTP 409 {"error_code": "quiet_hours"}
```
