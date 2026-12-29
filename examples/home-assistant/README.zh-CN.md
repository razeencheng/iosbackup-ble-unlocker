# Home Assistant 盲转发策略网关（参考设计提纲）

[English](README.md) · 简体中文

> **说明：** 本文档为 Auto-Authorization Protocol v1 的第三方集成设计提纲，而非可直接运行的 Home Assistant 插件。

你可以在独立 ESP32-C3/S3 解锁伴侣前方接入 Home Assistant 作为**盲转发条件策略闸门**（例如：仅在 iPhone 正在充电且卧室传感器判断处于睡眠时段时，才放行自动解锁请求）。

## 安全边界

- 如果 Home Assistant 与 `iosbackup` 运行在同一台 NAS 或家庭服务器上，**严禁在 Home Assistant 中保存 `Share_A` 或密码密文**。
- 仅将 `POST /v1/auth/unlock` 原样透传（保留 `webhook-id`、`webhook-timestamp`、`webhook-signature`、`X-IOSBK-Protocol-Version`、`X-IOSBK-Auth-Share` 与原始请求体字节）到物理隔离的 ESP32 伴侣板（经由 SPKI 钉扎 HTTPS）。
- 策略拒绝放行时（如白天亮屏或未充电），直接返回 `HTTP 409 Conflict` 与 `{"error_code":"quiet_hours"}`，让 `iosbackup` 优雅回退到手动解锁，不消耗硬件熔断次数。

## 策略逻辑示意

```yaml
# 概念性 Home Assistant Webhook / 反向代理策略规则：
# 仅在同时满足以下条件时转发解锁请求：
#   - sensor.iphone_battery_state == "Charging"
#   - input_boolean.sleep_mode == "on"
#   - 本地时间介于 02:30 至 05:30
# 否则返回 HTTP 409 {"error_code": "quiet_hours"}
```
