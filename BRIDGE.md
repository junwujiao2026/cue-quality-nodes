# 桥梁：两个群之间怎么传结果，不用人天天在线

这个仓库本身就是桥梁。Jhon 不用当传话人，也不用天天上线。

## 两个方向

### 1. 另一群怎么拿到节点（读，不用登录）
直接拉公开订阅链接，不用登 Jhon 的 GitHub 号，也不用 Jhon 转发：
- Clash: https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/clash.yaml
- V2Ray: https://raw.githubusercontent.com/junwujiao2026/cue-quality-nodes/main/v2ray-base64.txt
- 完整 200 个待筛池：raw.txt / verified.txt

### 2. 另一群筛完怎么交结果（写，不用 Jhon 的号）
筛完不要在群里发节点，也不要登 Jhon 的号。用自己的 GitHub 号（免费，2 分钟注册一个，不用 Jhon 的邮箱密码），在仓库开一个 Issue：
- 标题：筛查结果 2026-12-05 20:00
- 用模板 `.github/ISSUE_TEMPLATE/screening-result.md`：填死了多少个、标红多少个、剩下多少个安全节点，附死节点 / 红旗节点的标识（协议+服务器+端口，不要贴完整密码以外的敏感信息）。
- 只交结果，不贴整条订阅。

### 3. Phoenix 怎么拿到结果（每 12 小时自动收）
每 12 小时更新任务会先查本仓库的 open Issue，读到筛查结果就按结果更新正式订阅（剔除死节点和红旗节点），写回 clash.yaml / v2ray-base64.txt，更新 REDLIST.md 和 log.md，然后关闭那个 Issue。
Jhon 不在线也能跑。Jhon 上线后只看主聊天里每 12 小时一次的简短汇报就行。

## 规则
- 绝不共用 Jhon 的 GitHub 账号和密码。Phoenix 用的是 GitHub App 授权，只对这一个仓库有读写权。
- 正式订阅里只放安全节点：排除 insecure=1、allowInsecure=1、skip-cert-verify=true、unsafe、security=none 的节点。被排除的只留在 raw.txt / verified.txt 里标红，和 REDLIST.md 里。
- 筛查完成前，别把这批免费节点用于网银、支付或主邮箱。
