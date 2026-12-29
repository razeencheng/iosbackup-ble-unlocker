<p align="center">
  <img src="docs/logo-mark.svg" alt="iOS Backup BLE Unlocker logo" width="140" height="140">
</p>

<h1 align="center">iOS Backup BLE Unlocker</h1>

<p align="center">
  <strong>Hardware Bluetooth unlock companion for unattended overnight iPhone Wi-Fi backups.</strong>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#boot-button-and-led-reference">BOOT &amp; LEDs</a> ·
  <a href="#security-architecture">Security</a> ·
  <a href="#troubleshooting">Troubleshooting</a> ·
  <a href="#development-and-reproducible-builds">Development</a>
</p>

<p align="center">
  English · <a href="README.zh-CN.md">简体中文</a>
</p>

**iOS Backup BLE Unlocker** is a standalone, open-source (`Apache-2.0`) ESP32-C3 / ESP32-S3 firmware and zero-compile browser provisioning tool for [`razeencheng/iosbackup`](https://github.com/razeencheng/iosbackup). It implements the open **Auto-Authorization Protocol v1** over pinned-SPKI LAN HTTPS and Bluetooth LE HID (Keyboard) to automatically enter your iPhone passcode when iOS 16.1+ prompts *"Enter iPhone Passcode to Back Up"* during scheduled overnight Wi-Fi backups.

## Quick start

You need an **ESP32-C3** or **ESP32-S3** development board (4 MB Flash or larger), a data-capable USB-C cable, Chrome or Edge on a computer, a 2.4 GHz Wi-Fi network, and an [`iosbackup`](https://github.com/razeencheng/iosbackup) instance with your iPhone already paired for Wi-Fi backups.

> **Using Safari, Firefox, or headless Linux?** Use the offline [CLI provisioner](cli/iosbk-provision/README.md) instead of Web Serial.

**1. Open the zero-CDN Web Provisioner**

Choose one of the following options in **Chrome** or **Edge**:

- **Hosted GitHub Pages (recommended, zero download):** open [https://razeencheng.github.io/iosbackup-ble-unlocker/](https://razeencheng.github.io/iosbackup-ble-unlocker/)
- **Offline Release ZIP (air-gapped / local backup):** download and extract `provisioner-offline-v*.zip` from [GitHub Releases](https://github.com/razeencheng/iosbackup-ble-unlocker/releases/latest), then run:

```bash
./start-local.sh 8765
# Open http://127.0.0.1:8765/ in Chrome or Edge
```

> **Cloning this repo directly?** Prebuilt `.bin` binaries and `web-provisioner/firmware/manifest.json` are not committed to Git. Running `./web-provisioner/start-local.sh 8765` from a raw clone works immediately for **Steps 2–4** (`provision.html`) on an already-flashed board; for **Step 1** flashing from a raw clone, either use GitHub Pages / the Release ZIP above, or build and merge binaries locally first (see [Development and reproducible builds](#development-and-reproducible-builds)).

**2. Flash firmware (Step 1)**

1. Plug your ESP32-C3 or ESP32-S3 board into your computer over USB-C.
2. Select your board model (`ESP32-C3` or `ESP32-S3`).
3. Click **Connect USB & Flash**. The page verifies the local firmware SHA-256 and flashes it directly over Web Serial.

> Full flashing from `0x0` wipes existing board Wi-Fi, encrypted passcode, and Bluetooth bonds (any previously enabled hardware encryption slot is preserved and reused). If you already flashed the firmware and only want to update Wi-Fi, passcode, or Bluetooth pairing, click **Already flashed? Skip straight to setup**.

**3. Configure Wi-Fi & split-encrypted passcode offline (Step 2)**

1. In `iosbackup`, open **Settings → Unlock Companion** and copy your iPhone's **Device ID** (`sha256:...`).
2. Enter your 2.4 GHz Wi-Fi credentials, iPhone passcode type & passcode, Bluetooth keyboard name (1–29 UTF-8 bytes), and 6-digit Bluetooth pairing PIN.
3. Optionally enable **Hardware NVS Encryption** (uses 1 of 6 one-time chip eFuse key slots to transparently encrypt local flash secrets; completely safe to re-flash open-source firmware later).
4. Click **Write to Board**. Your browser splits and encrypts the passcode locally (with `CSP: connect-src 'none'`, zero network requests), writes it over USB, and immediately clears the form inputs.

**4. Pair Bluetooth on your iPhone (Step 3)**

1. Click **Open 60s Pairing Window**.
2. On your iPhone, open **Settings → Bluetooth**, tap your companion's name, and enter the 6-digit PIN.
3. Verify **Settings → Accessibility → Keyboards → Full Keyboard Access** is **OFF**.
4. Once paired, the board hides from public Bluetooth discovery and accepts only your bonded iPhone.

**5. Import the Pairing Bundle into `iosbackup` (Step 4)**

Copy the generated Pairing Bundle JSON, return to `iosbackup` → **Settings → Unlock Companion** → **Bind Companion**, paste it, and run **Probe** to verify green status. Unplug USB and power the board near your bedside charger.

> **Keep your Pairing Bundle private:** while it contains zero plaintext passcode, zero `Share_A`, and zero Wi-Fi credentials, it **does** contain `share_b` and `hmac_secret` used by `iosbackup` to authorize unlock requests. Never paste it into public GitHub issues, screenshots, or logs.

## Supported hardware

| Board | Chip | USB Port Support | BOOT GPIO | Onboard LED GPIO |
|---|---|---|---|---|
| **ESP32-C3** (SuperMini / DevKitM-1) | ESP32-C3 (4 MB+ Flash) | Native USB-Serial/JTAG **and** UART0 bridge (`CP210x`/`CH340`/`CH343`) | `GPIO9` | `GPIO8` (active-low) |
| **ESP32-S3** (S3 Zero / DevKitC-1) | ESP32-S3 (4 MB+ Flash) | Native USB-Serial/JTAG **and** UART0 bridge (`CP210x`/`CH340`/`CH343`) | `GPIO0` | `GPIO21` (active-high) |

Both native USB-Serial/JTAG and external USB-to-UART0 bridges work out of the box for flashing and provisioning.

## BOOT button and LED reference

> **Tip:** Watching the LED cadence is more reliable than counting seconds. For the first `2.5s` while holding `BOOT`, the LED pauses idle blinking and stays solid ON (or solid OFF on boards with inverted LED polarity). Release as soon as the LED switches into your target blink rhythm. `1.5s – 2.49s` is a 1-second anti-accidental dead zone (no action).

| Hold duration (50 ms debounce) | LED cue while holding / on release | Action | What to do after releasing |
|---|---|---|---|
| **Tap `< 1.5s`** (`50 ms – 1.49s`) | 1 blink on release | Prints a desensitized runtime status line over USB Serial | None (diagnostics only) |
| **Hold `2.5s – 5.9s`** | Solid for 2.5s → switches to **4 Hz steady blink**; 3 fast blinks on release | **Resets 2-strike hardware fuse (`0/2`)** + opens **120s** USB serial write window | **No Bluetooth re-pairing or Pairing Bundle re-import needed.** Open `iosbackup` `/auto-auth` and click **Probe** (and **Clear Cooldown** if a 6-hour cooldown is still active) |
| **Hold `6.0s – 9.9s`** | At 6.0s switches to **double-pulse**; 2 blinks on release | **Clears old Bluetooth bond** + opens **60s** pairing window *(never clears a 2-strike fuse lock)* | **Same iPhone:** tap **Forget This Device** in iPhone Bluetooth settings, then re-pair (existing Pairing Bundle stays valid; if fuse-locked, separately hold `2.5–5.9s`). **New iPhone:** pause the old device in `iosbackup`, then re-run Step 2 with the new iPhone's Device ID and import the new Pairing Bundle |
| **Hold `≥ 10.0s`** | At 10.0s switches to **10 Hz rapid blink** | **Factory wipe**: erases Wi-Fi, encrypted passcode, TLS cert, and Bluetooth bond and reboots *(keeps any hardware eFuse encryption slot reusable)* | Re-run the offline Web Provisioner wizard (no re-flash needed) and import the new Pairing Bundle into `iosbackup` |

### Idle LED status legend

| State | Blink cadence | Meaning |
|---|---|---|
| Unprovisioned (RF off) | `0.5 Hz` slow blink (1s on / 1s off) | Awaiting USB provisioning; Wi-Fi & BLE are off so first-time eFuse encryption is safe |
| Connecting to Wi-Fi | `2 Hz` steady blink (0.5s cycle) | Joining or reconnecting to your 2.4 GHz Wi-Fi network |
| Ready & connected | 1 short pulse (150 ms) every `10s` | Wi-Fi, HTTPS, and encrypted Bluetooth HID link to your bonded iPhone are all ready |
| Standby (BLE disconnected) | Double pulse every `4s` | Provisioned and on Wi-Fi; silently advertising for your bonded iPhone to auto-reconnect |
| Bluetooth pairing window | Rapid double pulse every `1s` (60s) | Discoverable now — connect in iPhone **Settings → Bluetooth** and enter the 6-digit PIN |
| 2-strike hardware fuse locked | **SOS Morse blink** (`... --- ...`) | Hard-locked (`HTTP 423`) after 2 unconfirmed unlocks — hold `BOOT` for `2.5–5.9s` to reset |

*Note: Onboard LED polarity differs across third-party ESP32 boards (active-low vs active-high). If solid ON/OFF looks inverted, follow the blink cadence.*

## Security architecture

1. **Split-Knowledge AES-256-GCM (zero single-point passcode storage)**:
   - `iosbackup` stores only the 32-byte `Share_B` and `K_hmac` (`whsec_...`) — **zero bytes of your passcode**.
   - The ESP32 stores only `Share_A`, `salt`, `nonce`, a fixed 64-byte ciphertext block (no length side-channel), and a 16-byte GCM tag in an atomic CRC32-sealed NVS blob (optionally hardware-encrypted via chip eFuse `HMAC_UP`). It **never stores `Share_B`**.
   - At unlock time, `DEK = HKDF-SHA256(Share_A || Share_B, salt, info)` is derived in RAM, decrypted, typed, and immediately scrubbed with `mbedtls_platform_zeroize()`.
2. **Write-before-keystroke & 2-strike hardware fuse**:
   - Before sending the first HID keystroke, the board atomically commits a 52-byte CRC32-protected `fuse_record_t` (`fail_count += 1`, setting `latched = 1` at `>= 2`) to NVS. If `nvs_commit()` fails, **0 keys are emitted** (`HTTP 500`).
   - Once latched (`2/2`, well before Apple's 4th-attempt lockout or 10th-attempt wipe), the lock persists across power cycles, rejects all unlocks with `HTTP 423 Locked`, and **cannot be cleared** by `confirmed`, `aborted`, or Bluetooth re-pairing — only by physically holding `BOOT` (`2.5–5.9s`).
   - If BLE is disconnected or unencrypted, the board returns `HTTP 502 ble_not_ready` without incrementing the fuse counter.
3. **Pinned ECDSA P-256 LAN HTTPS + NTP-free Challenge-Nonce**:
   - Generates an on-chip ECDSA P-256 keypair and self-signed certificate; exports its `sha256:<SPKI>` pin over USB Serial.
   - Authenticates all 5 endpoints with Standard Webhooks v1.0.0 HMAC-SHA256 plus a 4-slot RAM monotonic-clock single-use Challenge nonce (15s TTL, zero flash wear, works in air-gapped VLANs without NTP).
4. **1:1 strict Bluetooth HID keyboard**:
   - Compile-time `MAX_CONNECTIONS=1`, `MAX_BONDS=1`, LE Secure Connections + MITM 6-digit passkey (`SM_LVL=3`), non-discoverable silent reconnect advertising compatible with iOS 15-minute RPA rotation, host-layer peer identity verification, and Keyboard-only Report ID `0x01` (no Mouse).
   - `numeric_4` and `numeric_6` modes **never send Enter (`0x28`)**.
5. **Zero-CDN strict CSP provisioning**:
   - `web-provisioner/index.html` (`CSP: connect-src 'self'`): self-hosted `esptool-js`, SHA-256 verified flashing.
   - `web-provisioner/provision.html` (`CSP: connect-src 'none'`): strictly offline WebCrypto split-encryption with immediate form scrubbing.
   - Already-provisioned boards lock sensitive serial writes behind the physical 120-second `BOOT` gate; all stored secrets are strictly write-only.

### Safety notice

- **Schedule automatic backups strictly during overnight sleep hours.** A Bluetooth HID keyboard cannot inspect the active foreground iOS app; if an automatic unlock fires while you are actively typing in a chat or note, the passcode would be typed into that text field.
- Always verify **iPhone Settings → Accessibility → Keyboards → Full Keyboard Access** is **OFF**.

## Troubleshooting

- **USB serial port not listed or stuck connecting:** Confirm you are using a data-capable USB-C cable (not charge-only). Hold `BOOT`, tap `RST` (or replug USB while holding `BOOT`), release `BOOT`, then click Flash again.
- **`serial_gate_closed` error during provisioning:** The board is already provisioned. Hold the physical `BOOT` button for `2.5–5.9s` (release as soon as the LED switches to 4 Hz blink) to open the 120-second serial write window, then click **Refresh Status**.
- **`HTTP 423 fuse_locked` (LED blinking SOS `... --- ...`):** Two consecutive unlocks were not confirmed. Hold `BOOT` for `2.5–5.9s` until the LED blinks 4 Hz, release (3 confirmation blinks), then click **Probe** (and **Clear Cooldown** if needed) in `iosbackup`.
- **`HTTP 502 ble_not_ready`:** Ensure the board is powered near the iPhone, Bluetooth is ON on the iPhone, and the companion is still listed under **Settings → Bluetooth** (if forgotten, hold `BOOT` for `6.0–9.9s` to re-pair the same iPhone).
- **Changing Wi-Fi or iPhone passcode:** No need to re-flash. Hold `BOOT` for `2.5–5.9s`, open `provision.html`, rewrite Step 2, and paste the updated Step 4 Pairing Bundle into `iosbackup`.
- **Switching to a new iPhone:** Because a new iPhone has a different Device ID (`device_id_hash`), first pause the old device in `iosbackup`, then hold `BOOT` for `2.5–5.9s`, run Step 2 with the new Device ID, pair Bluetooth in Step 3, and import the new Pairing Bundle.

## Repository structure

```text
├── protocol_vectors.json            # Shared Protocol v1 Bit-Exact Test Vector #1 & Webhook Vectors A/B
├── docs/                            # Project logo mark
├── firmware/                        # ESP-IDF v6.0.3 firmware for ESP32-C3 & ESP32-S3
│   ├── partitions.csv               # 4 MB Dual-OTA layout (nvs 24 KB + ota_0/ota_1 1920 KB each)
│   ├── sdkconfig.defaults*          # NimBLE 1:1 + 4 KB dynamic mbedTLS buffers + dual USB-JTAG/UART0
│   ├── main/                        # crypto_split / fuse_nvs / nvs_store / tls_cert / ble_hid / https_srv / btn_led / serial_prov
│   ├── test_host/                   # Host Unity C unit tests (Vector #1, NVS fault/commit fail, Strike-2, HID, gates)
│   └── test_qemu/                   # QEMU ESP32-C3 virtual eFuse smoke test script
├── web-provisioner/                 # Zero-CDN dual-page Web Serial flasher & offline provisioner
│   ├── index.html / provision.html
│   ├── start-local.sh / .bat        # Local 127.0.0.1 static preview server
│   └── test/provisioner.test.mjs    # CSP / zero-CDN / WebCrypto Vector #1 / i18n / forbidden-keys tests
├── cli/iosbk-provision/             # Offline Python CLI fallback (Safari / Firefox / headless Linux)
├── scripts/hw_protocol_verify.go    # Standalone zero-dep Go pinned-SPKI Protocol v1 hardware verifier
└── examples/                        # Protocol v1 design references (Pico W / Linux BlueZ / Home Assistant)
```

## Development and reproducible builds

All unit tests run locally without hardware; reproducible firmware builds use the pinned `espressif/idf:v6.0.3` container image:

```bash
# 1. Host Unity C unit tests (13 tests)
make -C firmware/test_host test

# 2. Web Provisioner automated tests (CSP / WebCrypto Vector #1 / i18n / forbidden keys)
node --test web-provisioner/test/provisioner.test.mjs

# 3. Offline Python CLI crypto & validator self-test
python3 cli/iosbk-provision/iosbk_provision.py --self-test

# 4. Reproducible Docker firmware build & merged binary (esp32c3 or esp32s3)
docker run --rm --entrypoint /bin/bash \
  -v "$PWD:/project" -w /project/firmware \
  -e SOURCE_DATE_EPOCH=1767225600 \
  espressif/idf:v6.0.3 -c '
    . "${IDF_PATH}/export.sh"
    idf.py -B build-esp32c3 \
      -DSDKCONFIG="build-esp32c3/sdkconfig" \
      -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32c3" \
      -DIDF_TARGET=esp32c3 build
    mkdir -p ../web-provisioner/firmware
    python3 -m esptool --chip esp32c3 merge-bin --flash-mode dio --flash-freq 80m --flash-size 4MB \
      -o ../web-provisioner/firmware/iosbk-unlocker-esp32c3.bin \
      0x0     build-esp32c3/bootloader/bootloader.bin \
      0x8000  build-esp32c3/partition_table/partition-table.bin \
      0xf000  build-esp32c3/ota_data_initial.bin \
      0x20000 build-esp32c3/iosbackup_ble_unlocker.bin
  '
```

## Documentation

- [Offline CLI Provisioner](cli/iosbk-provision/README.md) · [中文](cli/iosbk-provision/README.zh-CN.md)
- [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- Reference adapters (design outlines):
  - [Home Assistant Blind-Proxy Policy Gate](examples/home-assistant/README.md) · [中文](examples/home-assistant/README.zh-CN.md)
  - [Linux / Raspberry Pi Zero 2 W (BlueZ HOGP)](examples/linux-bluez/README.md) · [中文](examples/linux-bluez/README.zh-CN.md)
  - [Raspberry Pi Pico W / Pico 2 W (BTstack)](examples/pico-w/README.md) · [中文](examples/pico-w/README.zh-CN.md)

## License and trademarks

Licensed under the [Apache License 2.0](LICENSE) (`Apache-2.0`). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for bundled and statically linked third-party licenses.

Copyright (C) 2026 Razeen Cheng. This project is not affiliated with, sponsored by, or endorsed by Apple Inc. or Espressif Systems.
