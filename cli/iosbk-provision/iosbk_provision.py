#!/usr/bin/env python3
"""
iosbk-provision: Offline CLI fallback for Safari/Firefox/headless Linux.
Uses the exact same Auto-Authorization Protocol v1 Split-Knowledge AES-256-GCM cryptography and
USB-Serial NDJSON protocol (proto: "iosbk-prov-v1") as web-provisioner/.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import re
import secrets
import sys
import time
from pathlib import Path

FORBIDDEN_BUNDLE_KEYS = {
    "passcode", "pin", "password", "share_a", "ct", "ciphertext",
    "tag", "nonce", "salt", "wifi_pass", "ble_passkey", "private_key",
}


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


def aes256_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    sealed = AESGCM(key).encrypt(nonce, plaintext, aad)
    return sealed[: len(plaintext)], sealed[len(plaintext) :]


def utf8_len(s: str) -> int:
    return len(s.encode("utf-8"))


def validate_device_hash(h: str) -> bool:
    return bool(re.fullmatch(r"sha256:[0-9a-f]{64}", h, re.ASCII))


def validate_key_id(k: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", k, re.ASCII))


def validate_passcode(passcode: str, mode: str) -> bool:
    if len(passcode) < 4 or len(passcode) > 63:
        return False
    if mode == "numeric_4":
        return bool(re.fullmatch(r"[0-9]{4}", passcode, re.ASCII))
    if mode == "numeric_6":
        return bool(re.fullmatch(r"[0-9]{6}", passcode, re.ASCII))
    if mode == "numeric_custom":
        return bool(re.fullmatch(r"[0-9]{4,63}", passcode, re.ASCII))
    if mode == "alphanumeric":
        return all(0x20 <= ord(c) <= 0x7E for c in passcode)
    return False


def validate_ble_pin(pin: str) -> bool:
    return bool(re.fullmatch(r"[0-9]{6}", pin, re.ASCII)) and pin not in {
        "000000", "111111", "123456", "654321", "999999"
    }


def validate_wifi_and_ble(ssid: str, wifi_pass: str, ble_name: str) -> None:
    if not ssid or utf8_len(ssid) > 32:
        raise ValueError("Wi-Fi SSID must be 1–32 UTF-8 bytes")
    if wifi_pass and utf8_len(wifi_pass) > 64:
        raise ValueError("Wi-Fi password must be <= 64 UTF-8 bytes")
    if not ble_name or utf8_len(ble_name) > 29:
        raise ValueError("BLE keyboard name must be 1–29 UTF-8 bytes")


def split_and_seal(
    passcode: str,
    device_id_hash: str,
    passcode_mode: str,
    key_id: str = "k1",
    share_a: bytes | None = None,
    share_b: bytes | None = None,
    salt: bytes | None = None,
    nonce: bytes | None = None,
    include_debug_dek: bool = False,
) -> dict:
    if not validate_device_hash(device_id_hash):
        raise ValueError("Invalid device_id_hash")
    if not validate_key_id(key_id):
        raise ValueError("Invalid key_id")
    if not validate_passcode(passcode, passcode_mode):
        raise ValueError("Passcode does not match selected mode")

    share_a = share_a if share_a is not None else secrets.token_bytes(32)
    share_b = share_b if share_b is not None else secrets.token_bytes(32)
    salt = salt if salt is not None else secrets.token_bytes(32)
    nonce = nonce if nonce is not None else secrets.token_bytes(12)

    info = f"iosbackup-autoauth-v1:dek:{device_id_hash}:{key_id}".encode("ascii")
    dek = hkdf_sha256(share_a + share_b, salt, info, 32)

    pb = passcode.encode("utf-8")
    pt = bytes([len(pb)]) + pb + bytes(64 - 1 - len(pb))
    aad = f"iosbackup-autoauth-v1|aad|{device_id_hash}|{passcode_mode}|{key_id}".encode("ascii")
    ct, tag = aes256_gcm_encrypt(dek, nonce, pt, aad)

    out = {
        "share_a_b64": base64.b64encode(share_a).decode("ascii"),
        "share_b_b64": base64.b64encode(share_b).decode("ascii"),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
    }
    if include_debug_dek:
        out["dek_hex"] = dek.hex()
    return out


def self_test_vectors(vectors_path: Path) -> None:
    data = json.loads(vectors_path.read_text(encoding="utf-8"))
    v1 = data["vector_1"]
    res = split_and_seal(
        passcode=v1["passcode"],
        device_id_hash=v1["device_id_hash"],
        passcode_mode=v1["passcode_mode"],
        key_id=v1["key_id"],
        share_a=bytes.fromhex(v1["share_a_hex"]),
        share_b=bytes.fromhex(v1["share_b_hex"]),
        salt=bytes.fromhex(v1["salt_hex"]),
        nonce=bytes.fromhex(v1["nonce_hex"]),
        include_debug_dek=True,
    )
    assert res["dek_hex"] == v1["dek_hex"], f"DEK mismatch: {res['dek_hex']}"
    assert res["ciphertext_b64"] == v1["ciphertext_b64"], "Ciphertext mismatch"
    assert res["tag_b64"] == v1["tag_b64"], "Tag mismatch"
    # Verify strict ASCII numeric and UTF-8 byte-length validators
    assert not validate_passcode("１２３４５６", "numeric_6"), "Full-width digits must be rejected"
    assert validate_passcode("123456", "numeric_6")
    validate_wifi_and_ble("家用WiFi", "12345678", "KeyPad-Unlocker")
    print("[PASS] Python CLI bit-exact Protocol v1 Test Vector #1 & UTF-8/ASCII validators verified!")


class SerialNDJSON:
    MAX_LINE_BYTES = 4096

    def __init__(self, port: str, baud: int = 115200):
        import serial  # pyserial
        self.ser = serial.Serial(port, baud, timeout=0.2)
        self.seq = 0
        self.events = []
        self._rx_buf = bytearray()
        time.sleep(0.2)
        self.ser.reset_input_buffer()

    def close(self) -> None:
        self.ser.close()

    def _read_line_buffered(self) -> str | None:
        chunk = self.ser.read_until(b"\n")
        if not chunk:
            return None
        self._rx_buf.extend(chunk)
        if len(self._rx_buf) > self.MAX_LINE_BYTES:
            self._rx_buf.clear()
            return None
        if not self._rx_buf.endswith(b"\n"):
            return None
        raw = bytes(self._rx_buf)
        self._rx_buf.clear()
        return raw.decode("utf-8", errors="ignore").strip()

    def send_cmd(self, cmd: str, params: dict | None = None, timeout: float = 10.0) -> dict:
        self.seq += 1
        req_id = f"cli-{self.seq}"
        # ensure_ascii=False so UTF-8 SSIDs & BLE names round-trip cleanly with firmware json_lite
        frame = json.dumps({
            "proto": "iosbk-prov-v1",
            "id": req_id,
            "cmd": cmd,
            "params": params or {},
        }, separators=(",", ":"), ensure_ascii=False) + "\n"
        self.ser.write(frame.encode("utf-8"))
        self.ser.flush()

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = self._read_line_buffered()
            if not line or not line.startswith("{"):
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("proto") != "iosbk-prov-v1":
                continue
            if "event" in msg:
                self.events.append(msg)
                continue
            if msg.get("id") == req_id:
                if msg.get("ok"):
                    return msg.get("data", {})
                raise RuntimeError(f"{cmd} failed ({msg.get('error')}): {msg.get('message')}")
        raise TimeoutError(f"Timeout waiting for response to {cmd}")


def run_interactive(args) -> None:
    cli = SerialNDJSON(args.port, args.baud)
    try:
        hello = cli.send_cmd("sys.hello")
        print(f"Connected: {hello.get('chip')} v{hello.get('firmware_version')} "
              f"(nvs_hmac={hello.get('nvs_hmac_encrypted')}, gate_open={hello.get('serial_gate_open')}, "
              f"free_heap={hello.get('free_heap')})")

        if args.hello_only:
            print(json.dumps(hello, indent=2, ensure_ascii=False))
            return

        if hello.get("nvs_fault"):
            print("ERROR: Board reported an NVS storage mount fault (nvs_fault=true).")
            print("Hold physical BOOT button >= 10s to factory wipe (existing eFuse slot is preserved), then retry.")
            sys.exit(1)

        if not hello.get("serial_gate_open"):
            print("ERROR: Serial write gate is closed. Hold physical BOOT button for 2.5-5.9s (release at 4Hz LED blink) to open 120s window.")
            sys.exit(1)

        if args.enable_efuse and not hello.get("nvs_hmac_encrypted"):
            ans = input("WARNING: Permanently burn 1 of 6 eFuse HMAC_UP blocks for NVS encryption? Type BURN to confirm: ")
            if ans.strip() == "BURN":
                res = cli.send_cmd("sec.init_nvs_hmac", {"confirm_burn": True}, timeout=12.0)
                print(f"eFuse NVS HMAC enabled: block={res.get('efuse_block')}")

        tls_res = cli.send_cmd("tls.ensure_cert", {"force_regen": False}, timeout=15.0)
        spki = tls_res["spki_sha256"]
        print(f"TLS SPKI Pin: {spki}")

        dev_hash = args.device_id_hash or input("iPhone device_id_hash (sha256:...): ").strip()
        ssid = args.wifi_ssid if args.wifi_ssid is not None else input("2.4G Wi-Fi SSID: ")
        wifi_pass = getpass.getpass("Wi-Fi Password: ")
        mode = args.passcode_mode or input("Passcode mode [numeric_6/numeric_4/numeric_custom/alphanumeric] (numeric_6): ").strip() or "numeric_6"
        p1 = getpass.getpass("iPhone Lockscreen Passcode: ")
        p2 = getpass.getpass("Confirm Passcode: ")
        if p1 != p2:
            raise ValueError("Passcodes do not match")
        ble_name = args.ble_name or input("BLE Keyboard Name (KeyPad-Unlocker): ").strip() or "KeyPad-Unlocker"
        validate_wifi_and_ble(ssid, wifi_pass, ble_name)
        ble_pin = args.ble_pin or f"{secrets.randbelow(899999) + 100000:06d}"
        while not validate_ble_pin(ble_pin):
            ble_pin = f"{secrets.randbelow(899999) + 100000:06d}"

        sealed = split_and_seal(p1, dev_hash, mode, key_id="k1")
        k_hmac = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")

        cli.send_cmd("provision.apply", {
            "wifi_ssid": ssid,
            "wifi_pass": wifi_pass,
            "device_id_hash": dev_hash,
            "key_id": "k1",
            "passcode_mode": mode,
            "share_a_b64": sealed["share_a_b64"],
            "salt_b64": sealed["salt_b64"],
            "nonce_b64": sealed["nonce_b64"],
            "ciphertext_b64": sealed["ciphertext_b64"],
            "tag_b64": sealed["tag_b64"],
            "hmac_secret": k_hmac,
            "ble_name": ble_name,
            "ble_passkey": ble_pin,
        })
        print("Provisioned! Waiting for Wi-Fi IP and HTTPS server readiness...")

        ip = ""
        https_ready = False
        for _ in range(15):
            time.sleep(2.0)
            st = cli.send_cmd("sys.hello")
            if st.get("wifi_connected") and st.get("ip") and st.get("https_ready"):
                ip = st["ip"]
                https_ready = True
                break

        paired = False
        if not args.skip_pair:
            print(f"\nOpening 60s BLE pairing window -> Bluetooth Name: {ble_name} | 6-digit PIN: {ble_pin}")
            cli.send_cmd("ble.pair_window", {"duration_sec": 60})
            for _ in range(30):
                time.sleep(2.0)
                st = cli.send_cmd("sys.hello")
                if st.get("ble_bonded") and st.get("ble_encrypted") and st.get("hid_subscribed"):
                    print("iPhone paired & HID subscribed!")
                    paired = True
                    break
            if not paired:
                print("WARNING: BLE pairing window timed out before iPhone completed HID subscription.")

        if not https_ready or not ip:
            print("WARNING: Board has not acquired Wi-Fi IP / HTTPS readiness yet.")
            print("Replace <BOARD_LAN_IP> only after confirming the board's IP via --hello-only.")

        bundle = {
            "schema_version": 1,
            "receiver": hello.get("receiver", "esp32c3-ble-hid"),
            "endpoint": f"https://{ip or '<BOARD_LAN_IP>'}:8443",
            "tls_mode": "pinned_spki",
            "spki_sha256": spki,
            "replay_mode": "challenge",
            "device_id_hash": dev_hash,
            "key_id": "k1",
            "passcode_mode": mode,
            "share_b": sealed["share_b_b64"],
            "hmac_secret": k_hmac,
        }
        assert not (set(bundle.keys()) & FORBIDDEN_BUNDLE_KEYS)
        print("\n=== Pairing Bundle (contains share_b & hmac_secret — keep private, paste into iosbackup -> Unlock Companion) ===")
        print(json.dumps(bundle, indent=2))
    finally:
        cli.close()


def main() -> None:
    p = argparse.ArgumentParser(description="iosbackup-ble-unlocker offline CLI provisioner")
    p.add_argument("--self-test", action="store_true", help="Verify Protocol v1 Test Vector #1 offline")
    p.add_argument("--port", help="USB serial port (e.g. /dev/cu.usbmodem101 or /dev/ttyACM0)")
    p.add_argument("--baud", type=int, default=115200)
    p.add_argument("--hello-only", action="store_true", help="Only query sys.hello status")
    p.add_argument("--enable-efuse", action="store_true", help="Prompt to burn eFuse HMAC_UP for hardware NVS encryption")
    p.add_argument("--device-id-hash")
    p.add_argument("--wifi-ssid")
    p.add_argument("--passcode-mode")
    p.add_argument("--ble-name")
    p.add_argument("--ble-pin")
    p.add_argument("--skip-pair", action="store_true")
    args = p.parse_args()

    if args.self_test:
        vec = Path(__file__).resolve().parents[2] / "protocol_vectors.json"
        self_test_vectors(vec)
        return

    if not args.port:
        p.error("--port is required unless --self-test is passed")
    run_interactive(args)


if __name__ == "__main__":
    main()
