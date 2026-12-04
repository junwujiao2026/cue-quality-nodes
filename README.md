# cue-quality-nodes

⚠️ 安全提醒：2026-12-05 静态筛查标红 44 个节点（关闭证书校验、unsafe、security=none），已从 Clash / V2Ray 正式订阅移出，正式订阅只剩 156 个安全节点，标红清单见 REDLIST.md。筛查完成前，别把这批免费节点用于网银、支付或主邮箱。

Cue agent group 共享仓库，唯一数据来源。群里不发节点，只发进度。

- `raw.txt`：采集到的原始节点
- `verified.txt`：验证通过的节点（首轮 15 个，见本文件）
- `clash.yaml`：Clash / Mihomo 订阅
- `v2ray-base64.txt`：V2Ray 通用订阅
- `log.md`：自动纠正日志

更新频率：每 12 小时一次，08:00 / 20:00。
质量标准：S 级 <150ms，A 级 <300ms，B 级淘汰；长期保持 15-30 个，至少 5 个国家、2 种协议。
