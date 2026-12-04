#!/usr/bin/env python3
"""GitHub Action version: fetch Au1rxx + free18 + NodesRadar Trojan, dedup safe-first,
pick 750 safe nodes (VLESS 355, SS 291, VMess 83, Hy2 15, Trojan 6), regenerate subscriptions.
Runs on GitHub, no Phoenix tokens, no approval needed."""
import base64, json, pathlib, re, urllib.parse, urllib.request, collections, datetime, sys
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
    with open(REPO/"log.md","a",encoding="utf-8") as f: f.write(f"| {now} | GitHub Action 定时更新 {len(selected)} 个安全节点 | Au1rxx + free18 + NodesRadar Trojan | - |\n")
    print(f"done: {len(proxies)} proxies")

if __name__=="__main__": main()
