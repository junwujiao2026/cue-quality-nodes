#!/usr/bin/env python3
"""GitHub Action version: fetch Au1rxx + free18 + NodesRadar + looomix + zixf, dedup safe-first,
pick 750 safe nodes (VLESS 355, SS 291, VMess 83, Hy2 15, Trojan 6), regenerate subscriptions.
S/A pinning: the 54 screened-good endpoints from Issue #1 are kept whenever still available
(fresh pull first, else the current all.txt in this checkout).
Residential pinning: the 4 confirmed residential endpoints are kept the same way.
Residential candidates: scripts/residential_candidates.txt (56 non-mainland residential
endpoints confirmed 2026-12-06) is merged into the candidate pool every run; candidates
must pass the TCP test (not exempt), but an alive candidate is pinned into the final
batch for that run; a dead candidate stays in the file and is retested next run.
Telegram candidates: scripts/telegram_candidates.txt (top150 nodes mined from public
Telegram channels 2026-12-06) gets exactly the same treatment as the residential
candidates; both files form one merged candidate pool with per-file endpoint sets.
CF candidates: scripts/cf_candidates.txt (16 VLESS nodes from Jhon's public Cloudflare
account edgetunnel, musetest.kdns.fr, added 2026-12-06) gets exactly the same treatment
again.
Live sources (Jhon's standing rule, 2026-12-06): a vetted source is fetched fresh
every round and goes through the same fetch -> safety-screen -> dedup -> liveness
test -> re-screen pipeline as the original sources. looomix/Node-Configs
(configs/protocols/AllProtocols.txt, plain URI list) was briefly a static
candidate group and was converted to a live source the same day;
chenzhihan1751-cyber/node-sub-zixf (sub/base64.txt, base64 container) was added
as a live source directly.
CF cap (Jhon 2026-12-06): CF-fronted nodes in the final batch — identified the
same way cf_swap identifies them — must never exceed 300 in total; if they would, CF
candidates are trimmed last-in-first-out until within the cap.
Device-matrix outputs (Jhon 2026-12-06): probe/*.json keep per-device test
records separately (desktop Mihomo / iPhone Shadowrocket / V2Ray device) —
devices are not one environment, and the Action's remote tests are
remote_only reference, never a device verdict. After the batch is finalized,
three extra outputs are emitted from the SAME batch: desktop-mihomo.yaml
(identical rendering to clash.yaml), v2ray-device.txt (identical content to
v2ray-base64.txt), and iphone-shadowrocket.txt. The iPhone file is a
SURVIVOR edition (Jhon 2026-12-06, superseding the earlier exclusion model
— too many batch nodes are dead from his China network): a node is included
ONLY if it is (a) CF-fronted (same identification as cf_swap), (b) verified
reachable from real mainland-China exits (scripts/cn_survivors.txt, a
2026-12-05/06 snapshot, reference-grade), or (c) residential-classified
(RESIDENTIAL4 or the residential candidates file). Probe exclusions
(iphone_failed / regional_unavailable) still apply on top. Every included
node is renamed <类别>｜<国家><NN> (category priority 住宅 > CF优选 > 国内实测；
country from the static scripts/node_geo.json map, omitted when unknown);
only the name/fragment changes, connection parameters stay byte-identical.
All other outputs keep the full batch exactly as before. Probe files and
the survivor/geo data files missing or malformed are treated as empty and
never fail the run.
Three-strike rule (Jhon 2026-12-06): a candidate endpoint that tests dead in 3
consecutive update cycles is permanently removed from its candidates file — no
indefinite retention. Strike counts persist in scripts/dead_strikes.json (committed
by the workflow); an alive test resets the count. One or two deads only skip the
round. S/A 54 and the residential 4 are not candidates and never gain strikes.
CF优选 swap: after pinning, Cloudflare-compatible nodes (CF anycast server, or domain +
ws/grpc + TLS; never reality, never the pinned endpoints) get their server swapped to a
same-port BestCF优选 candidate; if the BestCF lists cannot be fetched the swap is skipped.
Runs on GitHub, no Phoenix tokens, no approval needed."""
import base64, ipaddress, json, pathlib, re, urllib.parse, urllib.request, collections, datetime, sys, socket, time, concurrent.futures
try:
    import yaml
except ImportError:
    print("PyYAML missing"); sys.exit(1)

REPO = pathlib.Path(__file__).resolve().parent.parent
SOURCES = [
    "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/v2ray-base64.txt",
    "https://raw.githubusercontent.com/free18/v2ray/main/v.txt",
    "https://radarhub.top/by-protocol/trojan.txt",
    "https://radarhub.top/v2ray.txt",
    "https://raw.githubusercontent.com/looomix/Node-Configs/main/configs/protocols/AllProtocols.txt",
    "https://raw.githubusercontent.com/chenzhihan1751-cyber/node-sub-zixf/main/sub/base64.txt",
]
def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode(errors="ignore").strip()
def decode_lines(txt):
    txt = txt.strip()
    try:
        d = base64.b64decode(txt + "=" * (-len(txt) % 4)).decode(errors="ignore")
        lines = [l.strip() for l in d.splitlines() if l.strip()]
        if lines and all("://" in l for l in lines[:5]):
            return lines
    except Exception:
        pass
    return [l.strip() for l in txt.splitlines() if l.strip()]
def flag_reason(u):
    low = u.lower(); reasons = []
    if "insecure=1" in low: reasons.append("关闭证书校验 insecure=1")
    if "allowinsecure=1" in low: reasons.append("关闭证书校验 allowInsecure=1")
    if "skip-cert-verify" in low: reasons.append("关闭证书校验 skip-cert-verify")
    if "unsafe" in low: reasons.append("unsafe")
    if "security=none" in low: reasons.append("security=none")
    if u.startswith("vmess://"):
        try:
            data = json.loads(base64.b64decode(u.split("://",1)[1].split("?",1)[0].split("#",1)[0] + "="*(-len(u.split("://",1)[1].split("?",1)[0].split("#",1)[0])%4)).decode())
            if data.get("skip-cert-verify"): reasons.append("关闭证书校验 skip-cert-verify")
        except Exception: pass
    return reasons

# 筛查 Issue #1（2026-12-05 03:37-03:43）综合 S/A 端点：S 25 + A 29 = 54，仅 host:port
SA54 = [
    "108.181.133.138:443", "108.181.88.2:443", "134.195.196.211:18000", "138.199.42.68:8080",
    "149.40.57.134:19999", "15.204.247.244:443", "169.197.140.247:19999", "172.111.36.123:19999",
    "185.215.132.9:19999", "185.230.230.18:19999", "193.151.160.9:19999", "193.151.163.18:19999",
    "38.107.226.140:19999", "38.121.43.18:19999", "38.121.43.231:19999", "38.22.17.129:19999",
    "38.22.17.219:19999", "38.64.138.135:19999", "38.91.107.19:19999", "38.91.107.57:19999",
    "45.86.51.18:19999", "66.163.125.120:19999", "67.220.85.46:18000", "67.220.95.3:18000",
    "84.20.27.183:19999",
    "108.181.9.202:443", "137.184.89.151:19999", "142.202.51.22:19999", "151.241.19.29:19999",
    "162.251.62.31:19999", "169.197.142.68:19999", "173.244.56.6:443", "173.244.56.9:443",
    "178.83.185.156:8080", "185.176.206.9:19999", "193.29.139.168:8080", "193.29.139.235:443",
    "198.46.171.187:23331", "23.162.200.198:18000", "38.109.228.110:19999", "38.114.120.221:19999",
    "38.143.66.146:19999", "38.91.107.188:19999", "62.210.101.87:19327", "67.220.73.247:443",
    "79.137.99.183:19999", "82.38.31.165:443", "82.38.31.186:8080", "82.38.31.194:8080",
    "82.38.31.213:8080", "82.38.31.46:8080", "82.38.31.49:8080", "84.17.41.2:18000",
    "95.215.201.18:19999",
]
SA54_SET = set(SA54)

# 住宅 IP 端点（2026-12-06 分类确认：台湾中华电信 + 香港 HKT 住宅宽带），与 S/A 54 同级锁定保留
RESIDENTIAL4 = [
    "free.fugui.lol:19482", "free.fugui.lol:47396", "free.fugui.lol:51283",
    "6d889de6-tly2o0-tn28ki-mv7m.nw4.hyhuawei.com:443",
]
RES4_SET = set(RESIDENTIAL4)

def hostport(u):
    try:
        p = urllib.parse.urlparse(u)
        if p.scheme == "vmess":
            d = json.loads(base64.b64decode(p.netloc + "=" * (-len(p.netloc) % 4)).decode())
            return f"{d.get('add')}:{d.get('port')}"
        if p.hostname is None:
            return None
        return f"{p.hostname}:{p.port}"
    except Exception:
        return None

# 候选文件（每轮并入候选池测活，通的锁定纳入，死的留文件下轮重测）：
# 住宅候选（境外，2026-12-06 分类确认）+ TG候选（Telegram 公开频道 top150，2026-12-06）
# + CF候选（公共 Cloudflare 账号 edgetunnel 节点，2026-12-06）
CANDIDATES_FILE = pathlib.Path(__file__).resolve().parent / "residential_candidates.txt"
TG_CANDIDATES_FILE = pathlib.Path(__file__).resolve().parent / "telegram_candidates.txt"
CF_CANDIDATES_FILE = pathlib.Path(__file__).resolve().parent / "cf_candidates.txt"

def load_candidates_file(path, label):
    """Load a candidates file (one URI per line, # comments).
    Returns (uris, endpoint_set). Safety filter re-applied; hy2:// normalized.
    On any error returns ([], set()) so the update never fails on this file."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except Exception as e:
        print(f"{label}文件读取失败，跳过:", e)
        return [], set()
    uris = []
    seen = set()
    for line in lines:
        u = line.strip()
        if not u or u.startswith("#"):
            continue
        u = u.replace("hy2://", "hysteria2://")
        if flag_reason(u):
            continue
        if u not in seen:
            seen.add(u)
            uris.append(u)
    eps = set()
    for u in uris:
        hp = hostport(u)
        if hp:
            eps.add(hp)
    print(f"{label}加载：{len(uris)} 条 URI，{len(eps)} 个端点")
    return uris, eps

def load_residential_candidates():
    return load_candidates_file(CANDIDATES_FILE, "住宅候选")

RES_CANDIDATES, RES_CAND_SET = load_residential_candidates()
TG_CANDIDATES, TG_CAND_SET = load_candidates_file(TG_CANDIDATES_FILE, "TG候选")
CF_CANDIDATES, CF_CAND_SET = load_candidates_file(CF_CANDIDATES_FILE, "CF候选")

# 设备矩阵探针（Jhon 2026-12-06）：probe/*.json 按设备分别保存实测记录
# （电脑 Mihomo / iPhone 小火箭 / V2Ray 设备），三种环境不混用；Action 的远程
# 测活只是 remote_only 参考，永远不能覆盖设备实测结论。探针文件缺失/损坏按空处理。
PROBE_DIR = REPO / "probe"
PROBE_FILES = ("iphone-shadowrocket.json", "desktop-mihomo.json", "v2ray-device.json")
# iPhone 默认订阅的剔除状态（排除法，Jhon 2026-12-06）：只有记录为这两种状态的
# 端点才从 iPhone 输出中剔除，其余照常保留
IPHONE_EXCLUDE_STATUSES = {"iphone_failed", "regional_unavailable"}

def load_probe_results(filename):
    """Load one probe file's results dict {host:port: {"status": ...}}.
    Missing/malformed file or unexpected shape returns {}; never raises."""
    try:
        data = json.loads((PROBE_DIR / filename).read_text(encoding="utf-8"))
        results = data.get("results") if isinstance(data, dict) else None
        if isinstance(results, dict):
            return {str(k): v for k, v in results.items() if str(k)}
        print(f"探针文件 {filename} 结构异常，按空处理")
    except Exception as e:
        print(f"探针文件 {filename} 读取失败，按空处理:", e)
    return {}

def load_probes():
    """Load all device probe files. Returns {filename: results dict}."""
    return {name: load_probe_results(name) for name in PROBE_FILES}

def iphone_exclusion_set(probes=None):
    """Endpoints excluded from the iPhone default output: those recorded
    iphone_failed or regional_unavailable in probe/iphone-shadowrocket.json.
    Exclusion model (Jhon 2026-12-06): everything not recorded with one of
    those two statuses stays in the iPhone output."""
    if probes is None:
        probes = load_probes()
    excluded = set()
    for hp, entry in probes.get("iphone-shadowrocket.json", {}).items():
        status = entry.get("status") if isinstance(entry, dict) else entry
        if status in IPHONE_EXCLUDE_STATUSES:
            excluded.add(hp)
    return excluded

# iPhone 幸存者版数据源（Jhon 2026-12-06）：(b) 国内实测端点快照
# scripts/cn_survivors.txt —— 2026-12-05/06 用真实大陆出口（重庆电信/成都联通/
# 南京移动等，出口 IP 已核验）TCP 测通的端点，一行一个 host:port，# 为注释。
# 快照性质：端点会随池子轮换失效，有新的国内实测数据时整表替换。
CN_SURVIVORS_FILE = pathlib.Path(__file__).resolve().parent / "cn_survivors.txt"

def load_cn_survivors():
    """Load the CN-egress verified endpoint set. Missing/malformed = empty; never raises."""
    try:
        eps = set()
        for line in CN_SURVIVORS_FILE.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                eps.add(s)
        print(f"国内实测幸存者加载：{len(eps)} 个端点")
        return eps
    except Exception as e:
        print("国内实测幸存者文件读取失败，按空处理:", e)
        return set()

CN_SURVIVORS_SET = load_cn_survivors()

# 端点→国家静态映射（scripts/node_geo.json 的 "geo" 字段），仅供 iPhone 输出命名；
# 来源 residential-review.json + 住宅候选/分类工件（2026-12-06 构建）。缺失/损坏按空处理。
NODE_GEO_FILE = pathlib.Path(__file__).resolve().parent / "node_geo.json"

def load_node_geo():
    """Load the endpoint -> Chinese country name map. Never raises."""
    try:
        data = json.loads(NODE_GEO_FILE.read_text(encoding="utf-8"))
        geo = data.get("geo") if isinstance(data, dict) else None
        if isinstance(geo, dict):
            m = {str(k): str(v) for k, v in geo.items() if str(k) and str(v)}
            print(f"节点国家映射加载：{len(m)} 个端点")
            return m
        print("node_geo.json 结构异常，按空处理")
    except Exception as e:
        print("node_geo.json 读取失败，按空处理:", e)
    return {}

NODE_GEO = load_node_geo()

def _rename_fragment(u, new_name):
    """Return u with ONLY its display name replaced by new_name.
    Non-vmess: the #fragment is replaced (percent-encoded, same convention as
    the residential tier files). vmess: the name lives in the JSON payload's
    "ps" field — set it there; every other payload field is preserved.
    On any parse failure the original URI is returned unchanged."""
    p = urllib.parse.urlparse(u)
    if p.scheme == "vmess":
        try:
            data = json.loads(base64.b64decode(p.netloc + "=" * (-len(p.netloc) % 4)).decode())
            data["ps"] = new_name
            body = base64.b64encode(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()).decode()
            return "vmess://" + body
        except Exception:
            return u
    quoted = urllib.parse.quote(new_name, safe="")
    if "#" in u:
        return u.split("#", 1)[0] + "#" + quoted
    return u + "#" + quoted

def build_iphone_survivor(selected, excluded_eps):
    """Build the survivor-edition iPhone output from the finalized batch.
    Inclusion (Jhon 2026-12-06): (a) CF-fronted, (b) CN-egress verified,
    (c) residential-classified (RESIDENTIAL4 or residential candidates).
    Probe exclusions apply on top. Category priority: 住宅 > CF优选 > 国内实测.
    Returns (renamed_uris, counts_by_category, probe_excluded_among_eligible)."""
    res_eps = RES4_SET | RES_CAND_SET
    counters = collections.Counter()
    counts = {"住宅": 0, "CF优选": 0, "国内实测": 0}
    out = []
    excluded_n = 0
    for u in selected:
        hp = hostport(u)
        if hp is not None and hp in res_eps:
            cat = "住宅"
        elif _is_cf_fronted(u):
            cat = "CF优选"
        elif hp is not None and hp in CN_SURVIVORS_SET:
            cat = "国内实测"
        else:
            continue
        if hp is not None and hp in excluded_eps:
            excluded_n += 1
            continue
        country = NODE_GEO.get(hp) if hp else None
        key = (cat, country or "")
        counters[key] += 1
        nn = f"{counters[key]:02d}"
        name = f"{cat}｜{country}{nn}" if country else f"{cat}｜{nn}"
        out.append(_rename_fragment(u, name))
        counts[cat] += 1
    return out, counts, excluded_n

# 三振状态：{endpoint "host:port": 连续测活失败轮数}，由工作流随批提交持久化
STRIKES_FILE = pathlib.Path(__file__).resolve().parent / "dead_strikes.json"

def load_strikes():
    """Load the three-strike state. Missing/corrupt file = empty state; never raises."""
    try:
        data = json.loads(STRIKES_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): int(v) for k, v in data.items() if str(k)}
    except Exception as e:
        print("三振状态读取失败，按空状态处理:", e)
    return {}

def save_strikes(strikes):
    """Persist the three-strike state. Write failure is logged, never fatal."""
    try:
        STRIKES_FILE.write_text(json.dumps(strikes, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    except Exception as e:
        print("三振状态写入失败（不中断）:", e)

def prune_candidates_file(path, retired_eps):
    """Permanently remove retired (3-strike) endpoints' URIs from a candidates file
    on disk. Preserves the # header lines and refreshes the counts in the header
    (条 URI / 个端点 / 个唯一IP） when present. Returns URIs removed; never raises."""
    if path is None or not retired_eps:
        return 0
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except Exception as e:
        print("候选文件重写失败（读取）:", path, e)
        return 0
    kept_lines = []
    removed = 0
    for line in lines:
        s = line.strip()
        if s and not s.startswith("#"):
            if hostport(s.replace("hy2://", "hysteria2://")) in retired_eps:
                removed += 1
                continue
        kept_lines.append(line)
    if not removed:
        return 0
    n_uris = 0; eps_left = set(); ips_left = set()
    for line in kept_lines:
        s = line.strip()
        if s and not s.startswith("#"):
            n_uris += 1
            hp = hostport(s.replace("hy2://", "hysteria2://"))
            if hp:
                eps_left.add(hp)
                ips_left.add(hp.rpartition(":")[0])
    def _fix_header(line):
        if not line.strip().startswith("#"):
            return line
        line = re.sub(r"\d+\s*条\s*URI", f"{n_uris} 条 URI", line)
        line = re.sub(r"共\s*\d+\s*条", f"共 {n_uris} 条", line)
        line = re.sub(r"\d+\s*个端点", f"{len(eps_left)} 个端点", line)
        line = re.sub(r"\d+\s*个唯一IP", f"{len(ips_left)} 个唯一IP", line)
        return line
    try:
        path.write_text("\n".join(_fix_header(l) for l in kept_lines) + "\n", encoding="utf-8")
    except Exception as e:
        print("候选文件重写失败（写入）:", path, e)
        return 0
    return removed

def pin_sa54(selected, fresh_pool, fallback_uris):
    """Ensure the 54 S/A endpoints stay in the pool. Returns (selected, kept, swapped, missing)."""
    sel_hp = {}
    for u in selected:
        k = hostport(u)
        if k:
            sel_hp.setdefault(k, u)
    fresh_by_hp = {}
    for u in fresh_pool:
        k = hostport(u)
        if k in SA54_SET:
            fresh_by_hp.setdefault(k, u)
    fb_by_hp = {}
    for u in fallback_uris:
        k = hostport(u)
        if k in SA54_SET:
            fb_by_hp.setdefault(k, u)
    kept = 0; swapped = 0; missing = []
    for hp in SA54:
        if hp in sel_hp:
            kept += 1
            continue
        uri = fresh_by_hp.get(hp) or fb_by_hp.get(hp)
        if not uri:
            missing.append(hp)
            continue
        scheme = uri.split("://")[0]
        idx = None
        for i in range(len(selected) - 1, -1, -1):
            if selected[i].split("://")[0] == scheme and hostport(selected[i]) not in SA54_SET and hostport(selected[i]) not in RES4_SET:
                idx = i
                break
        if idx is None:
            for i in range(len(selected) - 1, -1, -1):
                if hostport(selected[i]) not in SA54_SET and hostport(selected[i]) not in RES4_SET:
                    idx = i
                    break
        if idx is None:
            missing.append(hp)
            continue
        selected[idx] = uri
        sel_hp[hp] = uri
        kept += 1
        swapped += 1
    seen = set(); deduped = []
    for u in selected:
        if u not in seen:
            seen.add(u); deduped.append(u)
    if len(deduped) < 750:
        for u in fresh_pool:
            if len(deduped) >= 750:
                break
            if u not in seen:
                seen.add(u); deduped.append(u)
    return deduped[:750], kept, swapped, missing

def pin_residential(selected, fresh_pool, fallback_uris):
    """Ensure the 4 residential endpoints stay in the pool (same pinning as S/A 54).
    Returns (selected, kept, missing)."""
    sel_hp = {}
    for u in selected:
        k = hostport(u)
        if k:
            sel_hp.setdefault(k, u)
    src_by_hp = {}
    for u in list(fresh_pool) + list(fallback_uris):
        k = hostport(u)
        if k in RES4_SET:
            src_by_hp.setdefault(k, u)
    kept = 0; missing = []
    for hp in RESIDENTIAL4:
        if hp in sel_hp:
            kept += 1
            continue
        uri = src_by_hp.get(hp)
        if not uri:
            missing.append(hp)
            continue
        scheme = uri.split("://")[0]
        idx = None
        for i in range(len(selected) - 1, -1, -1):
            if selected[i].split("://")[0] == scheme and hostport(selected[i]) not in SA54_SET and hostport(selected[i]) not in RES4_SET:
                idx = i
                break
        if idx is None:
            for i in range(len(selected) - 1, -1, -1):
                if hostport(selected[i]) not in SA54_SET and hostport(selected[i]) not in RES4_SET:
                    idx = i
                    break
        if idx is None:
            missing.append(hp)
            continue
        selected[idx] = uri
        sel_hp[hp] = uri
        kept += 1
    seen = set(); deduped = []
    for u in selected:
        if u not in seen:
            seen.add(u); deduped.append(u)
    return deduped, kept, missing

# BestCF 优选源（2026-12-06 实测：cfyes/wetest 半小时级更新，vps789 每半小时监测，
# tiancheng 早中晚更新）；任一拉取失败只跳过该源，全部失败则跳过换入，绝不中断主流程
BESTCF_SOURCES = [
    "https://bestcf.pages.dev/cfyes/ipv4.txt",
    "https://bestcf.pages.dev/wetest/ipv4.txt",
    "https://bestcf.pages.dev/vps789/top100.txt",
    "https://bestcf.pages.dev/tiancheng/all.txt",
]
CF_ANYCAST_NETS = [ipaddress.ip_network(c) for c in [
    "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.159.0.0/16",
    "188.114.96.0/20", "198.41.128.0/17", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20",
    "197.234.240.0/22",
]]

def fetch_bestcf_candidates():
    """BestCF 名单每行 'host:port#备注'，返回 {port: [host,...]} 去重候选池（IP 或域名）。"""
    pools = collections.defaultdict(list)
    seen = set()
    for url in BESTCF_SOURCES:
        try:
            txt = fetch(url)
        except Exception as e:
            print("bestcf fetch failed", url, e)
            continue
        for line in txt.splitlines():
            line = line.strip().split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("[") and "]:" in line:  # [IPv6]:port
                host, _, port = line[1:].partition("]:")
            elif line.count(":") == 1:
                host, _, port = line.partition(":")
            else:
                continue
            host = host.strip()
            try:
                port = int(port.strip())
            except Exception:
                continue
            if not host or (host, port) in seen:
                continue
            seen.add((host, port))
            pools[port].append(host)
    return dict(pools)

def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except Exception:
        return False

def _is_cf_anycast(host):
    try:
        ip = ipaddress.ip_address(host)
    except Exception:
        return False
    return ip.version == 4 and any(ip in net for net in CF_ANYCAST_NETS)

def _cf_swappable(u):
    """(host, port) if u is a Cloudflare-compatible vless/trojan/vmess URI eligible for
    the BestCF优选 swap, else None. Never: reality nodes, S/A 54, residential 4."""
    hp = hostport(u)
    if not hp or hp in SA54_SET or hp in RES4_SET:
        return None
    p = urllib.parse.urlparse(u)
    if p.scheme == "vmess":
        try:
            data = json.loads(base64.b64decode(p.netloc + "=" * (-len(p.netloc) % 4)).decode())
            host = str(data.get("add", ""))
            port = int(data.get("port", 0))
        except Exception:
            return None
        if not host or not port:
            return None
        if _is_cf_anycast(host):
            return host, port
        if not _is_ip(host) and str(data.get("net", "")).lower() in ("ws", "grpc") and str(data.get("tls", "")).lower() == "tls":
            return host, port
        return None
    if p.scheme not in ("vless", "trojan"):
        return None
    try:
        if p.hostname is None or p.port is None:
            return None
    except Exception:
        return None
    q = {k: v[0] for k, v in urllib.parse.parse_qs(p.query).items()}
    if q.get("security", "").lower() == "reality":
        return None
    host = p.hostname
    if _is_cf_anycast(host):
        return host, p.port
    if not _is_ip(host) and q.get("type", "").lower() in ("ws", "grpc") and q.get("security", "").lower() == "tls":
        return host, p.port
    return None

def _swap_server(u, new_host):
    """Return u with its server replaced by new_host (port unchanged).
    If the original server was a domain and no sni is set, sni := original domain.
    All other params are preserved verbatim. Returns None if it cannot be rebuilt."""
    p = urllib.parse.urlparse(u)
    if p.scheme == "vmess":
        try:
            data = json.loads(base64.b64decode(p.netloc + "=" * (-len(p.netloc) % 4)).decode())
        except Exception:
            return None
        orig = str(data.get("add", ""))
        data["add"] = new_host
        if orig and not _is_ip(orig) and not data.get("sni"):
            data["sni"] = orig
        frag = ("#" + p.fragment) if p.fragment else ""
        return "vmess://" + base64.b64encode(json.dumps(data, separators=(",", ":")).encode()).decode() + frag
    try:
        port = p.port
    except Exception:
        return None
    if port is None:
        return None
    orig = p.hostname or ""
    q = {k: v[0] for k, v in urllib.parse.parse_qs(p.query).items()}
    query = p.query
    if orig and not _is_ip(orig) and "sni" not in q:
        query = (query + "&" if query else "") + "sni=" + urllib.parse.quote(orig, safe="")
    userinfo = (p.netloc.rsplit("@", 1)[0] + "@") if "@" in p.netloc else ""
    hostpart = f"[{new_host}]" if ":" in new_host else new_host
    return urllib.parse.urlunsplit((p.scheme, f"{userinfo}{hostpart}:{port}", p.path, query, p.fragment))

def cf_swap(selected):
    """Swap Cloudflare-compatible nodes' servers to BestCF优选 candidates of the same
    port (round-robin). Returns (selected, swapped_count). On any fetch failure the
    original selection is returned unchanged with 0 — the swap never fails the update."""
    try:
        pools = fetch_bestcf_candidates()
    except Exception as e:
        print("CF优选换入跳过：候选拉取异常", e)
        return selected, 0
    if not pools:
        print("CF优选换入跳过：候选池为空")
        return selected, 0
    print("CF优选候选池（端口: 候选数）:", {port: len(hosts) for port, hosts in sorted(pools.items())})
    counters = collections.Counter()
    out = []
    swapped = 0
    for u in selected:
        done = False
        try:
            target = _cf_swappable(u)
            if target:
                cands = pools.get(target[1])
                if cands:
                    new_host = cands[counters[target[1]] % len(cands)]
                    counters[target[1]] += 1
                    nu = _swap_server(u, new_host)
                    if nu and nu != u:
                        out.append(nu)
                        swapped += 1
                        done = True
        except Exception:
            done = False
        if not done:
            out.append(u)
    print(f"CF优选换入：{swapped} 个节点")
    return out, swapped

CF_FRONTED_CAP = 300

def _is_cf_fronted(u):
    """True if u is a CF-fronted node, identified exactly the way cf_swap
    identifies swap-eligible nodes (CF anycast server, or domain + ws/grpc + TLS)."""
    try:
        return _cf_swappable(u) is not None
    except Exception:
        return False

def enforce_cf_cap(selected, cand_uris):
    """Jhon's cap (2026-12-06): CF-fronted nodes in the final batch must not
    exceed 300 in total (cf_swap results + CF candidates + any other CF-host
    nodes). If the cap would be exceeded, trim CF candidates last-in-first-out
    (they were pinned last). Returns (selected, cf_total_after, trimmed)."""
    total = sum(1 for u in selected if _is_cf_fronted(u))
    if total <= CF_FRONTED_CAP:
        return selected, total, 0
    cand_set = set(cand_uris)
    out = list(selected)
    trimmed = 0
    i = len(out) - 1
    while total > CF_FRONTED_CAP and i >= 0:
        if out[i] in cand_set and _is_cf_fronted(out[i]):
            del out[i]
            total -= 1
            trimmed += 1
        i -= 1
    print(f"CF优选上限：CF 节点总数超过 {CF_FRONTED_CAP}，已按后进先出裁剪 CF候选 {trimmed} 个，现 CF 总数 {total}")
    return out, total, trimmed

def tcp_probe(uris):
    """TCP-probe a URI list from the Action runner (unrestricted egress).
    Returns {hostport: ms or None}. Note: runner is outside China, so this
    proves dead/alive globally, not GFW blocking in China."""
    targets = {}
    for u in uris:
        hp = hostport(u)
        if hp:
            targets.setdefault(hp, u.split("://")[0])
    def probe(item):
        hp, scheme = item
        host, _, port = hp.rpartition(":")
        t0 = time.time()
        try:
            with socket.create_connection((host, int(port)), timeout=4):
                return hp, round((time.time() - t0) * 1000, 1)
        except Exception:
            return hp, None
    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for hp, ms in ex.map(probe, targets.items()):
            out[hp] = ms
    return out

def tcp_test(selected):
    """Returns (summary, results dict hostport->ms)."""
    results = tcp_probe(selected)
    ok = {hp: ms for hp, ms in results.items() if ms is not None}
    buckets = {"<150ms": 0, "150-300ms": 0, ">300ms": 0}
    for ms in ok.values():
        if ms < 150: buckets["<150ms"] += 1
        elif ms < 300: buckets["150-300ms"] += 1
        else: buckets[">300ms"] += 1
    sa_ok = sum(1 for hp, ms in results.items() if hp in SA54_SET and ms is not None)
    scheme_by_hp = {}
    for u in selected:
        hp = hostport(u)
        if hp:
            scheme_by_hp.setdefault(hp, u.split("://")[0])
    per = collections.Counter(scheme_by_hp[hp] for hp in ok)
    summary = (f"TCP测活（Action出口，全端口）: 通 {len(ok)}/{len(results)}，死 {len(results)-len(ok)}，"
               f"延迟 <150ms {buckets['<150ms']} / 150-300ms {buckets['150-300ms']} / >300ms {buckets['>300ms']}，"
               f"S/A好节点通 {sa_ok}/54，各协议通 {dict(per)}")
    print(summary)
    return summary, results

def drop_dead_and_topup(selected, safe_pool, results, cand_groups=()):
    """Drop TCP-dead nodes and top back up to 750 with tested-alive fillers.
    Exempt from dropping: hysteria2 (UDP-based, TCP test does not apply),
    the locked S/A 54 endpoints, and nodes whose host:port cannot be parsed.
    Candidates (cand_groups: list of (label, uris, endpoint_set[, file_path]) —
    residential and Telegram files, identical semantics) are NOT exempt: they
    must pass the TCP test, but an alive candidate is pinned into the final
    batch (protected from the 750 cap, like S/A 54 / residential 4); a dead
    candidate is skipped this run and retested next run from its candidates
    file — except under the three-strike rule: an endpoint tested dead in 3
    consecutive cycles is retired permanently (its URIs are removed from the
    in-memory set and pruned from its candidates file on disk; strike state
    persists in scripts/dead_strikes.json). An alive test resets the strike
    count; untested endpoints gain no strike. Hysteria2 candidates follow the
    UDP rule (count as alive, never gain strikes); S/A 54 / residential 4
    endpoints never gain strikes.
    Returns (selected, dropped, topped, stats, retired_count) with
    stats = [(label, total_endpoints, alive_endpoints, included_endpoints)]."""
    def is_dead(u):
        if u.startswith("hysteria2://"):
            return False
        hp = hostport(u)
        if not hp or hp in SA54_SET or hp in RES4_SET:
            return False
        return hp in results and results[hp] is None
    kept = [u for u in selected if not is_dead(u)]
    dropped = len(selected) - len(kept)
    # --- candidate groups: probe endpoints not covered by `results`, pin alive ones ---
    groups = [(g[0], list(g[1]), set(g[2]), (g[3] if len(g) > 3 else None)) for g in cand_groups]
    cand_uris = [u for _, uris, _, _ in groups for u in uris]
    all_cand_eps = set()
    for _, _, eps, _ in groups:
        all_cand_eps |= eps
    have = set(kept)
    have_hp = {hostport(u) for u in kept}
    missing = [u for u in cand_uris if u not in have and hostport(u) not in have_hp]
    need_probe = [u for u in missing if hostport(u) not in results]
    extra = tcp_probe(need_probe) if need_probe else {}
    allres = dict(results); allres.update(extra)
    hy2_eps = {hostport(u) for u in cand_uris if u.startswith("hysteria2://")}
    def cand_alive(hp):
        # hysteria2 is UDP: the TCP test does not apply (same rule as everywhere else)
        return hp in hy2_eps or allres.get(hp) is not None
    for u in missing:
        hp = hostport(u)
        if cand_alive(hp):
            kept.append(u); have.add(u); have_hp.add(hp)
    # cap at 750 without cutting pinned endpoints (S/A 54, residential 4, alive candidates)
    if len(kept) > 750:
        protected = SA54_SET | RES4_SET | all_cand_eps
        excess = len(kept) - 750
        trimmed = []
        for u in reversed(kept):
            if excess > 0 and hostport(u) not in protected:
                excess -= 1
                continue
            trimmed.append(u)
        kept = list(reversed(trimmed))
    topped = 0
    if len(kept) < 750:
        have = set(kept)
        have_hp = {hostport(u) for u in kept}
        fillers = [u for u in safe_pool if u not in have and hostport(u) not in have_hp][:400]
        fill_results = tcp_probe(fillers) if fillers else {}
        for u in fillers:
            if len(kept) >= 750:
                break
            hp = hostport(u)
            if u.startswith("hysteria2://") or hp is None or fill_results.get(hp) is not None:
                kept.append(u); topped += 1
    kept = kept[:750]
    final_hp = {hostport(u) for u in kept}
    stats = []
    for label, _, eps, _ in groups:
        alive_n = sum(1 for hp in eps if cand_alive(hp))
        included = sum(1 for hp in eps if hp in final_hp)
        stats.append((label, len(eps), alive_n, included))
    # --- three-strike rule: candidate endpoint dead 3 cycles in a row retires ---
    def cand_verdict(hp):
        # True = tested alive this run, False = tested dead, None = not tested
        if hp in hy2_eps:
            return True
        if hp in allres:
            return allres[hp] is not None
        if hp in final_hp:
            return True
        return None
    strikes = load_strikes()
    retired_by_group = {}
    for gi, (label, uris, eps, path) in enumerate(groups):
        for hp in eps:
            if hp in SA54_SET or hp in RES4_SET:
                continue  # locked sets are not candidates; never gain strikes
            v = cand_verdict(hp)
            if v is True:
                strikes.pop(hp, None)
            elif v is False:
                n = int(strikes.get(hp, 0)) + 1
                if n >= 3:
                    retired_by_group.setdefault(gi, set()).add(hp)
                    strikes.pop(hp, None)
                else:
                    strikes[hp] = n
    retired_total = 0
    for gi, reps in retired_by_group.items():
        label, uris, eps, path = groups[gi]
        removed_uris = prune_candidates_file(path, reps)
        retired_total += len(reps)
        groups[gi] = (label, [u for u in uris if hostport(u) not in reps], eps - reps, path)
        print(f"三振：{label} 有 {len(reps)} 个端点连续 3 轮测活失败，永久移除（候选文件删 URI {removed_uris} 条）")
    save_strikes(strikes)
    stat_txt = "；".join(f"{label} {t} 个，测活通 {a} 个，已纳入 {i} 个" for label, t, a, i in stats)
    print(f"drop-dead: dropped {dropped}, topped up {topped}, final {len(kept)}, retired {retired_total}"
          + (f"；{stat_txt}" if stat_txt else ""))
    return kept, dropped, topped, stats, retired_total

def main():
    all_uris = []
    for url in SOURCES:
        try:
            lines = decode_lines(fetch(url)); print(url, len(lines)); all_uris.extend(lines)
        except Exception as e:
            print("fetch failed", url, e)
    all_uris = [u.replace("hy2://", "hysteria2://") for u in all_uris]
    # safe-first: drop flagged before dedup
    all_uris = [u for u in all_uris if not flag_reason(u)]
    seen=set(); uniq=[]
    for u in all_uris:
        try:
            p=urllib.parse.urlparse(u); scheme=p.scheme
            if scheme=="vmess":
                data=json.loads(base64.b64decode(p.netloc + "="*(-len(p.netloc)%4)).decode()); key=(scheme,data.get("add"),data.get("port"),data.get("id"))
            else: key=(scheme,p.hostname,p.port,p.username)
            if key in seen: continue
            seen.add(key); uniq.append(u)
        except Exception: continue
    print("unique safe", len(uniq), collections.Counter([x.split("://")[0] for x in uniq]))
    supported=["vless","vmess","ss","hysteria2","trojan"]
    safe=[u for u in uniq if u.split("://")[0] in supported]
    # 住宅候选 + TG候选并入候选池（按 URI 去重；安全过滤在加载时已重过一遍），在 CF 换入/测活之前
    _safe_set=set(safe)
    _new_cands=[u for u in RES_CANDIDATES if u not in _safe_set]
    safe.extend(_new_cands)
    _safe_set.update(_new_cands)
    print(f"住宅候选并入候选池：新增 {len(_new_cands)} 条（候选共 {len(RES_CANDIDATES)} 条）")
    _new_tg=[u for u in TG_CANDIDATES if u not in _safe_set]
    safe.extend(_new_tg)
    _safe_set.update(_new_tg)
    print(f"TG候选并入候选池：新增 {len(_new_tg)} 条（候选共 {len(TG_CANDIDATES)} 条）")
    _new_cf=[u for u in CF_CANDIDATES if u not in _safe_set]
    safe.extend(_new_cf)
    _safe_set.update(_new_cf)
    print(f"CF候选并入候选池：新增 {len(_new_cf)} 条（候选共 {len(CF_CANDIDATES)} 条）")
    by=collections.defaultdict(list)
    for u in safe: by[u.split("://")[0]].append(u)
    alloc={"vless":355,"ss":291,"vmess":83,"hysteria2":15,"trojan":6}
    selected=[]
    for k,n in alloc.items(): selected.extend(by.get(k,[])[:n])
    # fill up to 600 from remaining safe if a protocol is short
    if len(selected)<750:
        rest=[u for u in safe if u not in selected]; selected.extend(rest[:750-len(selected)])
    selected=selected[:750]
    print("selected", len(selected), collections.Counter([x.split("://")[0] for x in selected]))
    # S/A pinning: fallback = current all.txt in this checkout (pre-refresh batch)
    fallback = []
    try:
        fallback.extend([l.strip() for l in open(REPO/"all.txt") if l.strip()])
    except Exception as e:
        print("no current all.txt for pin fallback:", e)
    selected, kept, swapped, missing = pin_sa54(selected, safe, fallback)
    print(f"S/A pinning: kept {kept}/54 (swapped in {swapped}), missing {missing}")
    selected, res_kept, res_missing = pin_residential(selected, safe, fallback)
    print(f"Residential pinning: kept {res_kept}/4, missing {res_missing}")
    selected, cf_swapped = cf_swap(selected)
    test_summary, test_results = tcp_test(selected)
    selected, dropped_n, topped_n, cand_stats, retired_n = drop_dead_and_topup(selected, safe, test_results, [("住宅候选", RES_CANDIDATES, RES_CAND_SET, CANDIDATES_FILE), ("TG候选", TG_CANDIDATES, TG_CAND_SET, TG_CANDIDATES_FILE), ("CF候选", CF_CANDIDATES, CF_CAND_SET, CF_CANDIDATES_FILE)])
    selected, cf_total_n, cf_trimmed_n = enforce_cf_cap(selected, CF_CANDIDATES)
    test_summary += f"；已剔除死节点 {dropped_n} 个，补入测活通过 {topped_n} 个，最终 {len(selected)} 个"
    for _label, _t, _a, _i in cand_stats:
        test_summary += f"；{_label} {_t} 个，测活通 {_a} 个，已纳入 {_i} 个"
    test_summary += f"；三振扔掉 {retired_n} 个"
    test_summary += f"；CF优选总数 {cf_total_n}/300" + (f"（超限裁剪 CF候选 {cf_trimmed_n} 个）" if cf_trimmed_n else "")
    # 设备矩阵：批次定版后生成 iPhone 幸存者版（住宅/CF优选/国内实测三类，探针剔除叠加）
    # 日志口径：剔除数 = 本可入选幸存者版、但被 iPhone 探针记录（确认失败/地区不可用）挡掉的节点数
    iphone_excluded_eps = iphone_exclusion_set()
    iphone_selected, iphone_cat_counts, iphone_excluded_n = build_iphone_survivor(selected, iphone_excluded_eps)
    test_summary += f"；iPhone输出 {len(iphone_selected)} 个（住宅 {iphone_cat_counts['住宅']}/CF优选 {iphone_cat_counts['CF优选']}/国内实测 {iphone_cat_counts['国内实测']}，剔除 {iphone_excluded_n} 个）"
    # reuse generation: write uris to a temp file and import gen logic inline via exec of local gen? Instead generate here using the same code as gen200.py simplified by calling the repo's generation through a local file if present, else inline minimal
    # Inline generation (Clash YAML + v2ray base64 + all.txt + verified/raw + REDLIST)
    proxies=[]; names=[]
    def qparse(u):
        p=urllib.parse.urlparse(u); qs=urllib.parse.parse_qs(p.query); q={k:v[0] for k,v in qs.items()}; name=urllib.parse.unquote(p.fragment) if p.fragment else ""; return p,q,name
    for i,uri in enumerate(selected,1):
        p,q,name=qparse(uri); scheme=p.scheme
        if not name: name=f"{scheme}-{i:03d}"
        name=re.sub(r'[^\w\-\u4e00-\u9fff ]','',name).strip() or f"{scheme}-{i:03d}"
        base=name; n=2
        while name in names: name=f"{base}-{n}"; n+=1
        names.append(name)
        if scheme=="vless":
            proxy={"name":name,"type":"vless","server":p.hostname,"port":p.port or 443,"uuid":p.username}
            if q.get("flow"): proxy["flow"]=q["flow"]
            if q.get("security")=="tls": proxy["tls"]=True
            if q.get("security")=="reality":
                proxy["tls"]=True; ro={}
                if q.get("sni"): ro["servername"]=q["sni"]
                if q.get("pbk"): ro["public-key"]=q["pbk"]
                if q.get("sid"): ro["short-id"]=q["sid"]
                if q.get("fp"): ro["fingerprint"]=q["fp"]
                proxy["reality-opts"]=ro
            if q.get("sni") and q.get("security")!="reality": proxy["servername"]=q["sni"]
            if q.get("fp"): proxy["fingerprint"]=q["fp"]
            if q.get("alpn"): proxy["alpn"]=q["alpn"].split(",")
            net=q.get("type","tcp"); proxy["network"]=net
            if net=="ws":
                ws={}
                if q.get("path"): ws["path"]=urllib.parse.unquote(q["path"])
                if q.get("host"): ws["headers"]={"Host":q["host"]}
                if ws: proxy["ws-opts"]=ws
            proxies.append(proxy)
        elif scheme=="vmess":
            try: data=json.loads(base64.b64decode(p.netloc + "="*(-len(p.netloc)%4)).decode())
            except Exception: continue
            proxy={"name":name,"type":"vmess","server":data.get("add"),"port":int(data.get("port",443)),"uuid":data.get("id"),"alterId":int(data.get("aid",0) or 0),"cipher":data.get("scy","auto")}
            if data.get("tls")=="tls": proxy["tls"]=True
            if data.get("sni"): proxy["servername"]=data["sni"]
            net=data.get("net","tcp"); proxy["network"]=net
            if net=="ws":
                ws={}
                if data.get("path"): ws["path"]=data["path"]
                if data.get("host"): ws["headers"]={"Host":data["host"]}
                if ws: proxy["ws-opts"]=ws
            proxies.append(proxy)
        elif scheme=="ss":
            userinfo=p.username or ""
            try:
                decoded=base64.b64decode(userinfo + "="*(-len(userinfo)%4)).decode(); method,password=decoded.split(":",1)
            except Exception:
                method="aes-256-gcm"; password=userinfo
            proxies.append({"name":name,"type":"ss","server":p.hostname,"port":p.port or 8388,"cipher":method,"password":password})
        elif scheme=="hysteria2":
            proxy={"name":name,"type":"hysteria2","server":p.hostname,"port":p.port or 443,"password":p.username or ""}
            if q.get("sni"): proxy["sni"]=q["sni"]
            if q.get("obfs"): proxy["obfs"]={"type":q["obfs"],"password":q.get("obfs-password","")}
            proxies.append(proxy)
        elif scheme=="trojan":
            proxy={"name":name,"type":"trojan","server":p.hostname,"port":p.port or 443,"password":p.username or ""}
            if q.get("sni"): proxy["sni"]=q["sni"]
            if q.get("security")=="tls": proxy["tls"]=True
            net=q.get("type","tcp"); proxy["network"]=net
            if net=="ws":
                ws={}
                if q.get("path"): ws["path"]=urllib.parse.unquote(q["path"])
                if q.get("host"): ws["headers"]={"Host":q["host"]}
                if ws: proxy["ws-opts"]=ws
            proxies.append(proxy)
    config={"port":7890,"socks-port":7891,"allow-lan":False,"mode":"rule","log-level":"info","proxies":proxies,"proxy-groups":[{"name":"优选节点","type":"url-test","proxies":names,"url":"http://www.gstatic.com/generate_204","interval":300},{"name":"手动选择","type":"select","proxies":names+["DIRECT"]}],"rules":["MATCH,优选节点"]}
    with open(REPO/"clash.yaml","w",encoding="utf-8") as f:
        f.write(f"# Clash / Mihomo 订阅 - {len(proxies)} 个安全节点，每 12 小时由 GitHub Action 自动更新\n# 安全筛查：已排除关闭证书校验 / unsafe / security=none 的节点，清单见 REDLIST.md\n")
        yaml.safe_dump(config,f,allow_unicode=True,sort_keys=False)
    with open(REPO/"v2ray-base64.txt","w",encoding="utf-8") as f: f.write(base64.b64encode(("\n".join(selected)).encode()).decode())
    with open(REPO/"all.txt","w",encoding="utf-8") as f: f.write("\n".join(selected)+"\n")
    with open(REPO/"shadowrocket.txt","w",encoding="utf-8") as f: f.write("\n".join(selected)+"\n")
    with open(REPO/"iphone-shadowrocket.txt","w",encoding="utf-8") as f: f.write("\n".join(iphone_selected)+"\n")
    # 桌面 Mihomo / V2Ray 设备暂无独立实测数据：输出同一批，内容与 clash.yaml / v2ray-base64.txt 完全一致
    (REPO/"desktop-mihomo.yaml").write_bytes((REPO/"clash.yaml").read_bytes())
    (REPO/"v2ray-device.txt").write_bytes((REPO/"v2ray-base64.txt").read_bytes())
    header=f"节点池（{len(selected)}个安全节点）- 来源：Au1rxx + free18 + NodesRadar Trojan + looomix + zixf\n更新频率：每 12 小时，由 GitHub Action 自动更新\n提醒：免费公开节点随时失效，不要用它登录网银、支付、主邮箱等重要账号。\n\n"
    with open(REPO/"verified.txt","w",encoding="utf-8") as f:
        f.write(header)
        for idx,u in enumerate(selected,1): f.write(f"{idx}. {u}\n\n")
    with open(REPO/"raw.txt","w",encoding="utf-8") as f:
        f.write(header)
        for u in selected: f.write(f"{u}\n")
    now=datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    with open(REPO/"log.md","a",encoding="utf-8") as f: f.write(f"| {now} | GitHub Action 定时更新 {len(selected)} 个安全节点（保留 S/A 好节点 {kept}/54，住宅节点 {res_kept}/4，CF优选换入 {cf_swapped} 个）；{test_summary} | Au1rxx + free18 + NodesRadar Trojan + looomix + zixf + BestCF优选 | - |\n")
    print(f"done: {len(proxies)} proxies")

if __name__=="__main__": main()
