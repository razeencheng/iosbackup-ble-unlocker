# iosbk-provision (Offline CLI Provisioner)

[← Back to main README](../../README.md) · English · [简体中文](README.zh-CN.md)

Use this offline Python CLI when your browser does not support Web Serial (Safari / Firefox) or when provisioning an ESP32-C3 / ESP32-S3 Unlock Companion from a headless Linux host. It implements the exact same **Auto-Authorization Protocol v1** split-knowledge AES-256-GCM cryptography and USB Serial NDJSON protocol (`iosbk-prov-v1`) as the browser provisioner.

## Prerequisites

- Python 3.10+
- `pyserial` and `cryptography` (plus `esptool` if flashing a blank board)

```bash
pip install pyserial cryptography esptool
```

## Quick start

Run commands from the repository root:

**0. Flash firmware onto a new/blank board (skip if already flashed)**

Download `iosbk-unlocker-esp32c3.bin` (or `iosbk-unlocker-esp32s3.bin`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/razeencheng/iosbackup-ble-unlocker/releases/latest), verify the checksum, and flash from `0x0`:

```bash
# Replace esp32c3 with esp32s3 and adjust the serial port if needed
python3 -m esptool --chip esp32c3 --port /dev/cu.usbmodem101 write_flash 0x0 iosbk-unlocker-esp32c3.bin
```

**1. Verify local crypto vectors offline (no hardware required)**

```bash
python3 cli/iosbk-provision/iosbk_provision.py --self-test
```

**2. Check connected board status (`sys.hello`)**

```bash
python3 cli/iosbk-provision/iosbk_provision.py --port /dev/cu.usbmodem101 --hello-only
```

*(On Linux, ports are typically `/dev/ttyACM0` or `/dev/ttyUSB0`.)*

**3. Interactive provisioning**

If the board is already provisioned, hold its physical `BOOT` button for **2.5–5.9 seconds** (release as soon as the LED blinks at 4 Hz) to open the 120-second serial write window before running:

```bash
python3 cli/iosbk-provision/iosbk_provision.py --port /dev/cu.usbmodem101
```

Optional flags:
- `--enable-efuse`: Prompt for explicit `BURN` confirmation to enable one-time hardware NVS encryption via eFuse `HMAC_UP` (only when unprovisioned / RF off).
- `--skip-pair`: Skip opening the 60-second Bluetooth pairing window after writing configuration.
- `--device-id-hash`, `--wifi-ssid`, `--passcode-mode`, `--ble-name`: Pre-fill configuration fields.
- `--ble-pin`: Override the random 6-digit Bluetooth pairing PIN (avoid passing sensitive PINs on shared shells; omit to auto-generate a fresh random PIN). Wi-Fi and iPhone lockscreen passwords are always prompted interactively via `getpass`.
