# 自适应订阅：一个源，三个格式，自动更新

只记这一个源：600 个安全节点，每 12 小时自动更新，VLESS 偏多、Trojan 取全部可用。

## 一个主链接（最通用，自适应）
 plain URI 列表，Clash / V2Ray / sing-box 等多数客户端都能直接导入或经转换导入：
https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/all.txt

## 按客户端分
- Clash / Mihomo：https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/clash.yaml
- V2Ray / V2RayN / 通用 base64：https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/v2ray-base64.txt

三个链接内容同源，都是同一批 750 个安全节点，改一个就全改了，不用换链接。
筛查完成前，别用这批节点登网银、付钱、登主邮箱。

## Shadowrocket（小火箭）

小火箭直接订阅这个链接，和 all.txt 是同一批 750 个节点：

`https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/shadowrocket.txt`
