<p align="center">
  <img src="docs/logo-mark.svg" alt="iOS Backup BLE Unlocker 标志" width="140" height="140">
</p>

<h1 align="center">iOS Backup BLE Unlocker</h1>

<p align="center">
  <strong>面向夜间无人值守 Wi-Fi 备份的 iPhone 硬件蓝牙解锁伴侣。</strong>
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#boot-物理按键与-led-灯光速查">按键与灯光</a> ·
  <a href="#核心安全架构">安全机制</a> ·
  <a href="#常见问题排查">排错</a> ·
  <a href="#本地开发与可复现构建">开发与构建</a>
</p>

<p align="center">
  <a href="README.md">English</a> · 简体中文
</p>

**iOS Backup BLE Unlocker** 是独立开源（`Apache-2.0`）的 ESP32-C3 / ESP32-S3 自动解锁伴侣固件与零编译离线配网工具，配套 [`razeencheng/iosbackup`](https://github.com/razeencheng/iosbackup) 实现开放的 **Auto-Authorization Protocol v1** 协议。通过局域网 SPKI 钉扎 HTTPS 与低功耗蓝牙键盘（BLE HID），解决 iOS 16.1+ 夜间定时 Wi-Fi 备份时弹出「输入 iPhone 密码以备份」的人工阻塞问题。

## 快速开始

准备一块 **ESP32-C3** 或 **ESP32-S3** 开发板（4 MB 及以上 Flash）、一条支持数据传输的 USB-C 数据线、装有 Chrome 或 Edge 的电脑、家庭 2.4 GHz Wi-Fi，以及已配对好 Wi-Fi 备份的 [`iosbackup`](https://github.com/razeencheng/iosbackup) 服务。

> **使用 Safari、Firefox 或无头 Linux？** 可改用功能完全一致的[离线 CLI 配网工具](cli/iosbk-provision/README.zh-CN.md)。

**1. 打开零 CDN 网页刷机与配网工具**

在 **Chrome** 或 **Edge** 中任选以下方式打开：

- **托管 GitHub Pages（推荐，零下载）：** 打开 [https://razeencheng.github.io/iosbackup-ble-unlocker/](https://razeencheng.github.io/iosbackup-ble-unlocker/)
- **Release 离线包（纯离线 / 本地备份）：** 前往 [GitHub Releases](https://github.com/razeencheng/iosbackup-ble-unlocker/releases/latest) 下载并解压 `provisioner-offline-v*.zip`，运行：

```bash
./start-local.sh 8765
# 用 Chrome 或 Edge 打开 http://127.0.0.1:8765/
```

> **直接 `git clone` 源码仓库？** 仓库默认不提交预编译 `.bin` 二进制与 `web-provisioner/firmware/manifest.json`。在干净克隆目录运行 `./web-provisioner/start-local.sh 8765` 可直接用于已刷机开发板的**第 2–4 步**（`provision.html`）；如需执行**第 1 步**浏览器刷机，请使用上方 GitHub Pages / Release 离线包，或先按[本地开发与可复现构建](#本地开发与可复现构建)编译并合并固件。

**2. 刷写固件（第 1 步）**

1. 用 USB-C 数据线将 ESP32-C3 或 ESP32-S3 连接到电脑。
2. 选择对应的开发板型号（`ESP32-C3` 或 `ESP32-S3`）。
3. 点击**「连接 USB 并刷写固件」**，网页会在本地校验 SHA-256 并通过 Web Serial 直接写入。

> 整包刷写（从 `0x0` 写入）会清空板子原有的 Wi-Fi、密码密文与蓝牙绑定（已开启的芯片硬件加密槽会自动保留复用）。如果只是改 Wi-Fi、改密码或重配蓝牙，无需重刷，直接点击**「已经刷过固件？直接去填写配网」**跳过即可。

**3. 离线填写 Wi-Fi 与拆钥加密（第 2 步）**

1. 在 `iosbackup` 中打开**「设置 → 解锁伴侣」**，复制你的 iPhone **设备码**（`sha256:...`）。
2. 填入家庭 2.4G Wi-Fi 名称与密码、iPhone 锁屏密码类型与密码、蓝牙显示名称（1–29 字节 UTF-8）及 6 位蓝牙配对码。
3. 可按需勾选**「开启芯片硬件加密保护」**（永久占用芯片 6 个一次性 eFuse 密钥槽中的 1 块以透明加密本地配置，不影响日后自由重刷本固件或其他开源固件）。
4. 点击**「写入开发板」**。配网页已锁定 `CSP: connect-src 'none'`（零网络请求），锁屏密码仅在浏览器内存中拆分加密并直写 USB，写入后表单密码立即自动清空。

**4. 在 iPhone 上配对蓝牙（第 3 步）**

1. 点击**「开启 60 秒配对窗口」**。
2. 打开 iPhone **设置 → 蓝牙**，点击上方显示的蓝牙名称并输入 6 位配对码。
3. 顺手确认 iPhone **设置 → 辅助功能 → 键盘 → 全键盘控制**处于**关闭**状态。
4. 配对完成后开发板自动隐身，不再向周围其他手机曝光设备名，仅接受已绑定的 iPhone。

**5. 导入配对配置到 `iosbackup`（第 4 步）**

点击**「复制配对配置」**，回到 `iosbackup` **「设置 → 解锁伴侣」→「绑定伴侣」**粘贴并点一次**「探活」**确认绿灯就绪。随后即可拔掉 USB 线，将开发板插在夜间充电位置附近常驻供电。

> **请妥善保管配对配置（Pairing Bundle）：** 虽然其中不含明文锁屏密码、`Share_A` 或 Wi-Fi 密码，但仍包含用于授权解锁请求的 `share_b` 与 `hmac_secret`，请勿粘贴到公开 Issue、截图或日志中。

## 支持的开发板与接口

| 开发板 | 芯片 | USB 接口支持 | BOOT 按键 GPIO | 板载 LED GPIO |
|---|---|---|---|---|
| **ESP32-C3**（SuperMini / DevKitM-1） | ESP32-C3（4 MB+ Flash） | 原生 USB-Serial/JTAG **与** UART0 桥接口（`CP210x`/`CH340`/`CH343`）双口同时支持 | `GPIO9` | `GPIO8`（低电平亮） |
| **ESP32-S3**（S3 Zero / DevKitC-1） | ESP32-S3（4 MB+ Flash） | 原生 USB-Serial/JTAG **与** UART0 桥接口（`CP210x`/`CH340`/`CH343`）双口同时支持 | `GPIO0` | `GPIO21`（高电平亮） |

无论开发板使用片上原生 USB 口还是外部 USB 转串口桥接芯片，刷机与串口配网均即插即用。

## BOOT 物理按键与 LED 灯光速查

> **操作诀窍**：看 LED 变闪节奏比默数秒数更准！按住 `BOOT` 键的前 `2.5 秒`，LED 会先停闪转为常亮（部分反极性板子为常灭），看到突然切入目标闪烁节奏即立刻松手。`1.5s – 2.49s` 为 1 秒防误触空挡（松手不触发动作）。

| 按住时长（50ms 防抖） | 按住时 LED 预览 / 松手确认 | 触发动作 | 松手后后续步骤 |
|---|---|---|---|
| **短按 `< 1.5s`**（`50ms – 1.49s`） | 松手闪 **1 下** | 串口输出脱敏运行状态（Wi-Fi/HTTPS/BLE/熔断/堆内存） | 无需后续操作（仅接电脑排查串口日志用） |
| **长按 `2.5s – 5.9s`** | 前 2.5s 常亮（反极性常灭）→ 满 2.5s 切为 **4 Hz 均匀快闪**；松手快闪 **3 下** | **解除 2 次硬件熔断（复位 `0/2`）** + 开启 **120 秒** 串口写门 | **无需重配蓝牙、无需重导 Pairing Bundle**；回到 `iosbackup` `/auto-auth` 点一次**「探活」**同步恢复状态（如仍在 6 小时冷却期，再点一次「清除冷却」） |
| **长按 `6.0s – 9.9s`** | 满 6.0s 切为 **双闪节奏**；松手闪 **2 下** | **清空旧蓝牙绑定**并开启 **60 秒** 配对窗（*不会解除 2 次硬件熔断锁死*） | **同一台 iPhone 重配**：先在 iPhone「设置 → 蓝牙」忽略旧设备再重新配对（原有 Pairing Bundle 继续有效；若已熔断需另按 `2.5–5.9s` 解除）。**更换新 iPhone**：因新手机设备码不同，须先在 `iosbackup` 暂停旧任务，再回第 2 步以新设备码重新配网并导入新配置 |
| **长按 `≥ 10.0s`** | 满 10.0s 切为 **10 Hz 极速狂闪** | **恢复出厂设置**：清空 Wi-Fi、密码密文、TLS 证书与蓝牙绑定并重启（*保留已开启的硬件 eFuse 加密槽可复用*） | 重新走 Web 离线配网向导（无需重刷固件），并将新生成的 Pairing Bundle 重新导入 `iosbackup` |

### 空闲态 LED 灯光图例（未按 BOOT 键时）

| 状态 | 闪烁节奏 | 含义 |
|---|---|---|
| 未配网（射频关闭） | `0.5 Hz` 慢闪（亮 1s / 灭 1s） | 等待 USB 串口配网（Wi-Fi/BLE 关闭，可安全首次启用 eFuse） |
| 连接 Wi-Fi 中 | `2 Hz` 均匀闪烁（0.5s 周期） | 正在连接或自动重连家庭 2.4G Wi-Fi |
| 已连接就绪 | 每 `10 秒` 短闪 1 下（150ms 心跳） | Wi-Fi、HTTPS 与已绑定 iPhone 蓝牙加密链路全部就绪 |
| 已配网待机（未连蓝牙） | 每 `4 秒` 双闪 1 次 | 已配网且 Wi-Fi 正常，隐身等待已绑定 iPhone 自动回连 |
| 蓝牙配对窗开启 | 每 `1 秒` 快速双闪（60s） | 正在广播设备名，请在 iPhone「设置 → 蓝牙」输入 6 位码 |
| 2 次硬件熔断锁死 | **SOS 摩尔斯闪烁**（`... --- ...`） | 连续 2 次未确认解锁已硬锁（`HTTP 423`），需长按 `BOOT` `2.5–5.9s` 解除 |

*注：不同厂商开发板的板载 LED 极性可能相反（高电平亮或低电平亮），若常亮/常灭视觉颠倒属正常现象，按闪烁节拍判断即可。*

## 核心安全架构

1. **拆钥加密（Split-Knowledge AES-256-GCM，零单点密码落盘）**：
   - `iosbackup` 服务端仅保存 32B `Share_B` 与 `K_hmac`（`whsec_...`），**0 字节锁屏密码**。
   - ESP32 在原子 CRC32 校验 NVS（可选叠加芯片 eFuse `HMAC_UP` 透明加密）中仅保存 `Share_A`、`salt`、`nonce`、64B 定长密文（无长度侧信道）与 16B `tag`，**永不存 `Share_B`**。
   - 解锁瞬间于内存中派生 `DEK = HKDF-SHA256(Share_A || Share_B, salt, info)`，解密发键后立即调用 `mbedtls_platform_zeroize()` 擦除敏感缓冲。
2. **写盘先于按键 · 2 次永久硬件熔断**：
   - 发送首个 HID 按键前，先原子提交 52B CRC32 校验 `fuse_record_t`（`fail_count += 1`，`>= 2` 置位 `latched = 1`）；若 `nvs_commit()` 失败则发 **0 键**返回 `HTTP 500`。
   - 触发 2 次熔断（远早于 Apple 第 4 次锁定与第 10 次抹机）后掉电重启保持锁死，所有解锁返回 `HTTP 423 Locked`，`confirmed` / `aborted` / 重配蓝牙**均不可清除**，仅长按实体 `BOOT` 键 `2.5–5.9s` 可复位。
   - 蓝牙未连接或未加密时返回 `HTTP 502 ble_not_ready`，绝不误增熔断计数。
3. **局域网 ECDSA P-256 SPKI 钉扎 HTTPS + 无 NTP 单次 Challenge**：
   - 片上生成 ECDSA P-256 密钥与自签证书，通过 USB 串口导出 `sha256:<SPKI>` 指纹钉扎。
   - 全部 5 个端点强制 Standard Webhooks v1.0.0 HMAC-SHA256 验签，配合 4 槽 RAM 单调时钟 15s TTL 单次 Challenge（零 Flash 磨损、无外网/无 NTP 隔离 VLAN 100% 可用）。
4. **1:1 严格 BLE HID 键盘**：
   - 编译期锁死 `MAX_CONNECTIONS=1`、`MAX_BONDS=1`；强制 LE SC + MITM 6 位静态 Passkey（`SM_LVL=3`）；绑定后切入非可发现隐身广播（兼容 iOS 15 分钟 RPA 轮换，主机层强制已绑定对端身份地址门禁）；仅包含 Keyboard Report ID `0x01`（无 Mouse）。
   - `numeric_4` / `numeric_6` 模式**严禁发送回车键（`0x28`）**。
5. **零外部 CDN 双页离线配网**：
   - `web-provisioner/index.html`（`CSP: connect-src 'self'`）：自托管 `esptool-js`，校验 SHA-256 刷机。
   - `web-provisioner/provision.html`（`CSP: connect-src 'none'`）：严格离线 WebCrypto 本地拆钥，写入后自动清空表单。
   - 已配网设备须物理长按 `BOOT` 开启 120s 写门方可修改配置，所有已写入密钥只写不可读。

### 安全免责声明

- **强烈建议仅在夜间睡眠时段启用自动解锁**：蓝牙键盘无法感知 iPhone 当前前台界面，若亮屏使用聊天或备忘录时触发备份，锁屏密码会被直接键入文本框。
- 请务必确认 iPhone **设置 → 辅助功能 → 键盘 → 全键盘控制（Full Keyboard Access）** 处于 **关闭** 状态。

## 常见问题排查

- **找不到串口或一直卡在连接中：** 确认使用支持数据传输的 USB-C 线；按住 `BOOT` 不放、点按一次 `RST`（或按住 `BOOT` 重新插拔 USB）后松开，再点刷写。
- **配网提示 `serial_gate_closed`：** 板子已配过网。长按实体 `BOOT` 键 `2.5–5.9s`（看到 LED 切为 4 Hz 快闪即松手）开启 120 秒写入窗，再点**「重新读取状态」**。
- **返回 `HTTP 423 fuse_locked`（LED 闪 SOS `... --- ...`）：** 连续 2 次未确认已硬锁。长按 `BOOT` `2.5–5.9s` 看到 4 Hz 快闪松手（确认闪 3 下），回到 `iosbackup` 点一次**「探活」**（如在冷却期再点「清除冷却」）。
- **返回 `HTTP 502 ble_not_ready`：** 确认开发板放在 iPhone 附近通电、手机蓝牙开启且已配对列表中存在伴侣设备（若误删绑定，长按 `BOOT` `6.0–9.9s` 重配同一台 iPhone 即可）。
- **单独修改 Wi-Fi 或锁屏密码：** 无需重刷固件。长按 `BOOT` `2.5–5.9s` 开窗，打开 `provision.html` 重填第 2 步，再把第 4 步新生成的配置粘贴回 `iosbackup` 即可。
- **更换一台新 iPhone：** 新手机的设备码（`device_id_hash`）不同，不能沿用旧配置；先在 `iosbackup` 暂停旧设备任务，再长按 `BOOT` `2.5–5.9s` 开窗，回到第 2 步填入新设备码重新配网并导入新配置。

## 仓库结构

```text
├── protocol_vectors.json            # 三端共享协议 v1 Bit-Exact 测试向量 #1 与 Webhook 向量 A/B
├── docs/                            # 项目 Logo 资源
├── firmware/                        # ESP-IDF v6.0.3 ESP32-C3 & ESP32-S3 固件源码
│   ├── partitions.csv               # 4 MB 双 OTA 分区表（nvs 24 KB + ota_0/ota_1 各 1920 KB）
│   ├── sdkconfig.defaults*          # NimBLE 1:1 + 4 KB 动态 mbedTLS 缓冲 + USB-JTAG/UART0 双口
│   ├── main/                        # crypto_split / fuse_nvs / nvs_store / tls_cert / ble_hid / https_srv / btn_led / serial_prov
│   ├── test_host/                   # 主机端 Unity C 单元测试（含存储故障/写盘失败/Strike-2/双门禁）
│   └── test_qemu/                   # QEMU ESP32-C3 虚拟 eFuse 冒烟测试脚本
├── web-provisioner/                 # 零 CDN 双页 Web Serial 刷机与离线配网工具
│   ├── index.html / provision.html
│   ├── start-local.sh / .bat        # 本地 127.0.0.1 静态预览脚本
│   └── test/provisioner.test.mjs    # CSP / 零外链 / WebCrypto Vector #1 / 双语 / 禁键测试
├── cli/iosbk-provision/             # Safari / Firefox / 无头 Linux 离线 Python CLI 降级工具
├── scripts/hw_protocol_verify.go    # 独立零依赖 Go SPKI 钉扎 HTTPS 硬件协议校验器
└── examples/                        # 第三方协议 v1 适配设计提纲（Pico W / Linux BlueZ / Home Assistant）
```

## 本地开发与可复现构建

所有单元测试无需硬件即可本地运行；固件可复现构建统一基于锁定版本的 `espressif/idf:v6.0.3` 容器镜像：

```bash
# 1. 主机端 Unity C 单元测试（13 项）
make -C firmware/test_host test

# 2. Web Provisioner 自动化测试（CSP / WebCrypto Vector #1 / 双语 / 禁键）
node --test web-provisioner/test/provisioner.test.mjs

# 3. 离线 Python CLI 密码学与校验自检
python3 cli/iosbk-provision/iosbk_provision.py --self-test

# 4. Docker 可复现编译固件并合并镜像（esp32c3 或 esp32s3）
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

## 延伸文档

- [离线 CLI 配网工具](cli/iosbk-provision/README.zh-CN.md) · [English](cli/iosbk-provision/README.md)
- [安全政策](SECURITY.md) · [参与贡献](CONTRIBUTING.md) · [第三方开源许可声明](THIRD_PARTY_NOTICES.md)
- 第三方硬件/网关参考设计提纲：
  - [Home Assistant 盲转发策略网关](examples/home-assistant/README.zh-CN.md) · [English](examples/home-assistant/README.md)
  - [Linux / Raspberry Pi Zero 2 W（BlueZ HOGP）](examples/linux-bluez/README.zh-CN.md) · [English](examples/linux-bluez/README.md)
  - [Raspberry Pi Pico W / Pico 2 W（BTstack）](examples/pico-w/README.zh-CN.md) · [English](examples/pico-w/README.md)

## 许可证与商标

项目源码采用 [Apache License 2.0](LICENSE)（SPDX: `Apache-2.0`）。随附与静态链接的第三方组件许可详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

Copyright (C) 2026 Razeen Cheng。本项目与 Apple Inc. 或 Espressif Systems 无隶属、赞助或背书关系。
