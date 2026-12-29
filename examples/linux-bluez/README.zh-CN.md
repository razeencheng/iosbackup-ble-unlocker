# 独立 Linux / Raspberry Pi Zero 2 W（BlueZ HOGP）参考设计提纲

[English](README.md) · 简体中文

> **说明：** 本文档为独立 Linux 单板机实现 Auto-Authorization Protocol v1 的设计提纲，而非可直接运行的守护进程。
>
> **部署红线：** 严禁将该接收端与 `iosbackup` 部署在**同一台 NAS / Docker 宿主机**上，否则 `Share_A` 与 `Share_B` 处于同一信任边界内，会破坏拆钥加密隔离。
>
> **为何使用 BLE HOGP 而非 USB Gadget（`/dev/hidg0`）？** iOS USB 受限模式会在锁屏 1 小时后断开 USB 数据通道，导致夜间自动备份失败；应在独立单板机上使用 BlueZ GATT BLE HID（`bluetoothd --noplugin=input,hog`）。

## 关键实现要点

1. 启动局域网 HTTPS 服务（ECDSA P-256 证书，导出 `sha256:<SPKI>` 指纹），实现全部 5 个 Protocol v1 端点（`GET /v1/status`、`POST /v1/auth/challenge`、`POST /v1/auth/unlock`、`POST /v1/auth/confirmed`、`POST /v1/auth/aborted`）。
2. 通过 BlueZ GATT HID 发送首个按键前，必须原子落盘 `fuse.json.tmp` → `fsync()` → `rename()` → `fuse.json`（`fail_count += 1`，`>= 2` 置位 `latched = true`）。
3. 发送按键后立即覆写擦除内存中的 `Share_B`、`DEK` 与明文密码缓冲。
4. `numeric_4` 与 `numeric_6` 模式下**严禁**发送回车键 `KEY_RETURN (0x28)`。
