# 🌐 cue-quality-nodes

> 自动维护的免费节点池：多源采集 → 安全过滤 → 全端口测活 → 按设备出订阅，每 12 小时自动更新一轮。

![节点数量](https://img.shields.io/badge/节点-750-brightgreen)
![更新频率](https://img.shields.io/badge/更新-每12小时-blue)
![自动更新](https://img.shields.io/badge/GitHub%20Actions-自动运行-success)

当前池子：**750 个安全节点**，由 GitHub Actions 每 12 小时（08:00 / 20:00 CST）自动刷新，全部格式同批生成、同步发布。

## 📥 订阅链接

| 文件 | 适用客户端 | 说明 |
|---|---|---|
| [all.txt](https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/all.txt) | 通用 | 纯文本节点列表（主订阅），多数客户端可直接导入 |
| [clash.yaml](https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/clash.yaml) | Clash / Mihomo | Clash 格式订阅 |
| [desktop-mihomo.yaml](https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/desktop-mihomo.yaml) | 电脑 Mihomo | 桌面端专用，与 clash.yaml 同批节点 |
| [v2ray-base64.txt](https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/v2ray-base64.txt) | V2Ray / V2RayN | Base64 编码订阅 |
| [v2ray-device.txt](https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/v2ray-device.txt) | V2Ray 设备 | V2Ray 设备专用，与 v2ray-base64.txt 同批节点 |
| [shadowrocket.txt](https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/shadowrocket.txt) | Shadowrocket（小火箭） | 小火箭通用订阅 |
| [iphone-shadowrocket.txt](https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/iphone-shadowrocket.txt) | iPhone 小火箭（推荐） | 按机主 iPhone 实测结果做排除过滤：实测确认不可用的节点会被剔除，其余照常 |

## 📱 各客户端导入方法

**Shadowrocket（小火箭）**

1. 复制上面的 `iphone-shadowrocket.txt` 链接（不要用 clash.yaml，小火箭导不了）。
2. 打开小火箭，点右上角「+」，类型选择「Subscribe」。
3. 粘贴链接，点完成保存。
4. 回到首页点更新，即可拉取最新节点。

**Mihomo / Clash Verge（电脑）**

1. 复制 `clash.yaml`（或 `desktop-mihomo.yaml`）链接。
2. 打开 Clash Verge →「订阅 / 配置」→「导入」。
3. 粘贴链接并下载，启用该配置即可。

**V2RayN**

1. 复制 `v2ray-base64.txt` 链接。
2. 打开 V2RayN →「订阅」→「订阅设置」→「添加」。
3. 粘贴链接保存后，点「更新订阅」拉取节点。

## 🔧 节点池怎么维护

- **来源**：Au1rxx、free18、NodesRadar 等公开源，加 Telegram 频道候选、住宅候选和自建 CF 优选节点。
- **安全过滤**：含 `insecure=1`、`allowInsecure`、`skip-cert-verify`、`unsafe`、`security=none` 的节点一律不进正式订阅，标红清单见 [REDLIST.md](REDLIST.md)。
- **锁定节点**：54 个 S/A 筛查好节点 + 4 个住宅端点，每轮无条件保留。
- **候选组**：住宅候选 21 个、TG 候选 97 个、CF 候选 200 个，每轮跟着全端口 TCP 测活；候选连续三轮测死（三振）永久移除，普通节点测死当轮剔除、再用测活通过的节点补回 750。
- **CF 优选上限**：CF 优选类节点总量不超过 300（当前约 231）。
- **每轮流程**：拉取 → 安全过滤 → 去重 → 锁定与候选合并 → 全端口测活 → 剔死补活 → 同步生成全部订阅文件。
- **设备实测**：`probe/` 分别记录桌面 Mihomo、iPhone 小火箭、V2Ray 设备的实测结果，互不代替；最终以 iPhone 小火箭实测为准，远程测活只作参考。

最近一轮测活通过的协议分布（约）：VLESS 313 / SS 222 / VMess 79 / Trojan 7 / Hysteria2 2。

## 📂 文件说明

- `log.md`：每轮更新日志（节点总数、测活结果、剔除/补入、候选组情况）。
- `verified.txt` / `raw.txt`：验证标注文件 / 原始采集节点（含标红说明）。
- `REDLIST.md`：安全标红清单。
- `probe/`：分设备实测记录（`desktop-mihomo.json`、`iphone-shadowrocket.json`、`v2ray-device.json`）。
- `scripts/`：自动更新脚本与候选名单。

## ⚠️ 免责声明

本仓库节点均来自公开免费来源，仅供学习与连通性测试使用。节点的可用性、速度与安全性不做任何保证，随时可能失效；请勿用于网银、支付等敏感用途，使用者自行承担风险。
