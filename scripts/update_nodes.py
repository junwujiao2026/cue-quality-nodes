#!/usr/bin/env python3
"""GitHub Action version: fetch Au1rxx + free18 + NodesRadar Trojan, dedup safe-first,
pick 750 safe nodes (VLESS 355, SS 291, VMess 83, Hy2 15, Trojan 6), regenerate subscriptions.
S/A pinning: the 54 screened-good endpoints from Issue #1 are kept whenever still available
(fresh pull first, else the current all.txt in this checkout).
Runs on GitHub, no Phoenix tokens, no approval needed."""
import base64, json, pathlib, re, urllib.parse, urllib.request, collections, datetime, sys, socket, time, concurrent.futures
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

def drop_dead_and_topup(selected, safe_pool, results):
    """Drop TCP-dead nodes and top back up to 750 with tested-alive fillers.
    Exempt from dropping: hysteria2 (UDP-based, TCP test does not apply),
    the locked S/A 54 endpoints, and nodes whose host:port cannot be parsed.
    Returns (selected, dropped_count, topped_count)."""
    def is_dead(u):
        if u.startswith("hysteria2://"):
            return False
        hp = hostport(u)
        if not hp or hp in SA54_SET or hp in RES4_SET:
            return False
        return hp in results and results[hp] is None
    kept = [u for u in selected if not is_dead(u)]
    dropped = len(selected) - len(kept)
    topped = 0
    if len(kept) < 750:
        have = set(kept)
        have_hp = {hostport(u) for u in kept}
        candidates = [u for u in safe_pool if u not in have and hostport(u) not in have_hp][:400]
        cand_results = tcp_probe(candidates) if candidates else {}
        for u in candidates:
            if len(kept) >= 750:
                break
            hp = hostport(u)
            if u.startswith("hysteria2://") or hp is None or cand_results.get(hp) is not None:
                kept.append(u); topped += 1
    print(f"drop-dead: dropped {dropped}, topped up {topped}, final {len(kept)}")
    return kept[:750], dropped, topped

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
    test_summary, test_results = tcp_test(selected)
    selected, dropped_n, topped_n = drop_dead_and_topup(selected, safe, test_results)
    test_summary += f"；已剔除死节点 {dropped_n} 个，补入测活通过 {topped_n} 个，最终 {len(selected)} 个"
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
    header=f"节点池（{len(selected)}个安全节点）- 来源：Au1rxx + free18 + NodesRadar Trojan\n更新频率：每 12 小时，由 GitHub Action 自动更新\n提醒：免费公开节点随时失效，不要用它登录网银、支付、主邮箱等重要账号。\n\n"
    with open(REPO/"verified.txt","w",encoding="utf-8") as f:
        f.write(header)
        for idx,u in enumerate(selected,1): f.write(f"{idx}. {u}\n\n")
    with open(REPO/"raw.txt","w",encoding="utf-8") as f:
        f.write(header)
        for u in selected: f.write(f"{u}\n")
    now=datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    with open(REPO/"log.md","a",encoding="utf-8") as f: f.write(f"| {now} | GitHub Action 定时更新 {len(selected)} 个安全节点（保留 S/A 好节点 {kept}/54）；{test_summary} | Au1rxx + free18 + NodesRadar Trojan | - |\n")
    print(f"done: {len(proxies)} proxies")

if __name__=="__main__": main()
