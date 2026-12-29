# Raspberry Pi Pico W / Pico 2 W（BTstack）参考设计提纲

[English](README.md) · 简体中文

> **说明：** 本文档为 RP2040/RP2350 平台适配 Auto-Authorization Protocol v1 的设计提纲，而非可直接编译的完整工程。

本提纲说明如何基于 Raspberry Pi Pico W / Pico 2 W（BTstack HOGP + lwIP + mbedTLS）适配硬件无关的 **iosbackup Auto-Authorization Protocol v1**。

## 必须满足的安全不变量

1. **拆钥加密（Split-Knowledge AES-256-GCM）**：仅在受保护 Flash 中保存 `Share_A`、`salt`、`nonce`、64 字节 `ciphertext`、16 字节 `tag` 与 `K_hmac`（Pico 2 / RP2350 可结合 OTP 锁定密钥加密），**永不保存 `Share_B`**。
2. **写盘先于按键 · 2 次硬件熔断**：预留末尾 4 KiB Flash 扇区存放 52 字节 CRC32 校验 `fuse_record_t`；必须在调用首个 BTstack `hids_device_send_input_report()` **之前**完成擦除、写入并校验 `fail_count += 1`（`>= 2` 置位 `latched = 1`）。
3. **单次 Challenge 防重放**：用 `time_us_64()` 单调时钟维护 4 槽 RAM 环形表（15 秒 TTL，零 Flash 磨损，不依赖 NTP）。
4. **BLE 安全基线**：BTstack SM 强制开启 `SM_AUTHREQ_SECURE_CONNECTION | SM_AUTHREQ_MITM_PROTECTION | SM_AUTHREQ_BONDING` 与 `IO_CAPABILITY_DISPLAY_ONLY`（6 位静态配对码）、单绑定、纯键盘报告描述符（Report ID `0x01`）。
5. **许可证提示**：BlueKitchen BTstack 在树莓派及非商业场景下免费，商业分发前请核对其授权条款。
