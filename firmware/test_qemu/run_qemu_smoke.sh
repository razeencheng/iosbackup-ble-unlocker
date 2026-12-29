#!/usr/bin/env bash
set -euo pipefail

# QEMU ESP32-C3 virtual eFuse boot smoke test (runs inside espressif/idf:v6.0.3).
# Production firmware enables both UART0 and USB-Serial/JTAG; QEMU requires an ESP32-C3
# machine revision compatible with CONFIG_ESP_REV_MIN_FULL (rev >= v0.3).
# Fails non-zero on panic/Guru Meditation Error instead of swallowing exit status.

BUILD_DIR="${1:-/project/firmware/build-esp32c3}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

FLASH_IMG="$TMP_DIR/flash.bin"
EFUSE_IMG="$TMP_DIR/efuse.bin"
LOG_FILE="$TMP_DIR/qemu.log"

dd if=/dev/zero bs=1024 count=1 of="$EFUSE_IMG" status=none

python3 -m esptool --chip esp32c3 merge-bin --pad-to-size 4MB \
  --flash-mode dio --flash-freq 80m --flash-size 4MB \
  -o "$FLASH_IMG" \
  0x0     "$BUILD_DIR/bootloader/bootloader.bin" \
  0x8000  "$BUILD_DIR/partition_table/partition-table.bin" \
  0xf000  "$BUILD_DIR/ota_data_initial.bin" \
  0x20000 "$BUILD_DIR/iosbackup_ble_unlocker.bin"

echo "[QEMU] Flash image merged ($FLASH_IMG). Running ESP32-C3 virtual eFuse boot smoke test..."
rc=0
timeout 12 qemu-system-riscv32 \
  -nographic \
  -machine esp32c3 \
  -drive file="$FLASH_IMG",if=mtd,format=raw \
  -drive file="$EFUSE_IMG",if=none,format=raw,id=efuse \
  -global driver=nvram.esp32c3.efuse,property=drive,value=efuse \
  -serial mon:stdio >"$LOG_FILE" 2>&1 || rc=$?

cat "$LOG_FILE"

if grep -qE "Guru Meditation Error|panic'ed|abort\(\) was called" "$LOG_FILE"; then
  echo "[QEMU FAIL] Firmware panicked during boot!" >&2
  exit 1
fi

if ! grep -q "iosbackup-ble-unlocker" "$LOG_FILE"; then
  echo "[QEMU FAIL] Expected firmware boot banner was not observed (rc=$rc)." >&2
  exit 1
fi

echo "[QEMU PASS] Boot banner observed with zero panics."
