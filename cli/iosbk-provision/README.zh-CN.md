# iosbk-provision（离线命令行配网工具）

[← 返回主文档](../../README.zh-CN.md) · [English](README.md) · 简体中文

当你使用不支持 Web Serial 的浏览器（Safari / Firefox）或在无头 Linux 主机上配置 ESP32-C3 / ESP32-S3 解锁伴侣时，可使用此离线 Python 命令行工具。它与网页版配网工具完全共享同一套 **Auto-Authorization Protocol v1** 拆钥加密算法与 USB 串口 NDJSON 协议（`iosbk-prov-v1`）。

## 运行依赖

- Python 3.10+
- `pyserial` 与 `cryptography`（如需给新板刷写固件，同时安装 `esptool`）

```bash
pip install pyserial cryptography esptool
```

## 快速上手

请在仓库根目录执行以下命令：

**0. 为全新/空白开发板刷写固件（若已刷好可跳过）**

前往 [GitHub Releases](https://github.com/razeencheng/iosbackup-ble-unlocker/releases/latest) 下载对应芯片的 `iosbk-unlocker-esp32c3.bin`（或 `iosbk-unlocker-esp32s3.bin`）与 `SHA256SUMS.txt`，校验哈希后从 `0x0` 刷入：

```bash
# 如为 ESP32-S3 请将 esp32c3 替换为 esp32s3，并按实际修改串口路径
python3 -m esptool --chip esp32c3 --port /dev/cu.usbmodem101 write_flash 0x0 iosbk-unlocker-esp32c3.bin
```

**1. 离线验证本地密码学向量（无需连接硬件）**

```bash
python3 cli/iosbk-provision/iosbk_provision.py --self-test
```

**2. 读取开发板运行状态（`sys.hello`）**

```bash
python3 cli/iosbk-provision/iosbk_provision.py --port /dev/cu.usbmodem101 --hello-only
```

*（Linux 下串口路径通常为 `/dev/ttyACM0` 或 `/dev/ttyUSB0`。）*

**3. 交互式写入配网与蓝牙配对**

若开发板已配过网，请先长按实体 `BOOT` 键 **2.5–5.9 秒**（看到 LED 切为 4 Hz 快闪即松手）开启 120 秒串口写入窗，再运行：

```bash
python3 cli/iosbk-provision/iosbk_provision.py --port /dev/cu.usbmodem101
```

常用可选参数：
- `--enable-efuse`：首次配网（射频未开启）时提示输入 `BURN` 确认启用一次性硬件 eFuse `HMAC_UP` 加密。
- `--skip-pair`：写入配置后跳过 60 秒蓝牙配对窗。
- `--device-id-hash`、`--wifi-ssid`、`--passcode-mode`、`--ble-name`：预填配置字段。
- `--ble-pin`：手动指定 6 位蓝牙配对码（不建议在共享终端明文传入，省略时会自动随机生成）。Wi-Fi 密码与锁屏密码始终通过 `getpass` 交互式隐式输入。
