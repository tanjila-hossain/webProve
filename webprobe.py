#!/usr/bin/env python3
"""
WebProbe - Lightweight web recon & security checker
Usage: python webprobe.py -t <target> [--html]
"""

import argparse, json, os, re, socket, sys, time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse

import requests, dns.resolver
from bs4 import BeautifulSoup

requests.packages.urllib3.disable_warnings()

# ── Settings ──────────────────────────────────────────────────────────────────
TIMEOUT = 7
THREADS = 12

PORTS = {
    21:"FTP", 22:"SSH", 25:"SMTP", 53:"DNS",
    80:"HTTP", 443:"HTTPS", 3306:"MySQL",
    3389:"RDP", 8080:"HTTP-Alt", 8443:"HTTPS-Alt",
}

WORDLIST = [
    "www","mail","api","admin","dev","staging","test","blog",
    "app","portal","shop","cdn","static","vpn","git","docs",
]

PATHS = [
    "/robots.txt", "/sitemap.xml", "/.env", "/.git/HEAD",
    "/admin", "/login", "/api", "/phpinfo.php",
    "/wp-admin", "/uploads", "/backup", "/swagger",
]

TECH = {
    "WordPress" : r"wp-content|wp-includes",
    "React"     : r"__reactFiber|react-dom",
    "Angular"   : r"ng-version|ng-app",
    "Vue.js"    : r"__vue__",
    "jQuery"    : r"jquery",
    "Laravel"   : r"laravel_session",
    "Django"    : r"csrfmiddlewaretoken",
    "Next.js"   : r"__NEXT_DATA__",
    "Nginx"     : r"nginx",
    "Apache"    : r"Apache",
    "PHP"       : r"X-Powered-By: PHP",
    "Cloudflare": r"CF-Cache-Status",
}

# ── Colors ────────────────────────────────────────────────────────────────────
RED="\033[91m"; GRN="\033[92m"; YLW="\033[93m"
BLU="\033[94m"; CYN="\033[96m"; DIM="\033[90m"; RST="\033[0m"

def tag(color, label, msg): print(f"{color}[{label}]{RST} {msg}")
def info(m):  tag(BLU, "*", m)
def good(m):  tag(GRN, "+", m)
def warn(m):  tag(YLW, "!", m)
def bad(m):   tag(RED, "-", m)
def dim(m):   print(f"{DIM}    {m}{RST}")
def rule(t):  print(f"\n{DIM}{'─'*52}{RST}\n{CYN}  {t}{RST}")

SEV_COLOR = {"critical":RED,"high":RED,"medium":YLW,"low":GRN,"info":DIM}
def finding(sev, msg):
    c = SEV_COLOR.get(sev, RST)
    print(f"  {c}[{sev[:4].upper()}]{RST} {msg}")

# ── HTTP helper ───────────────────────────────────────────────────────────────
SESSION = requests.Session()
SESSION.headers["User-Agent"] = "Mozilla/5.0 (WebProbe/1.0)"
SESSION.verify = False

def get(url, **kw):
    try: return SESSION.get(url, timeout=TIMEOUT, allow_redirects=True, **kw)
    except: return None

# ── Target parse ──────────────────────────────────────────────────────────────
def parse(raw):
    raw = raw.strip()
    if not raw.startswith(("http://","https://")):
        raw = "https://" + raw
    p    = urlparse(raw)
    host = p.hostname or ""
    if not host: return None
    ip = None
    try: ip = socket.gethostbyname(host)
    except: pass
    return {"host": host, "url": f"{p.scheme}://{host}", "scheme": p.scheme, "ip": ip}

# ═════════════════════════════════════════════════════════════════════════════
# PHASE 1 — RECON
# ═════════════════════════════════════════════════════════════════════════════
def recon(t):
    rule("Recon")
    host = t["host"]
    out  = {"dns":{}, "subdomains":[], "headers":{}, "techs":[], "ports":[]}

    # DNS
    info("DNS records")
    res = dns.resolver.Resolver(); res.lifetime = TIMEOUT
    for rt in ["A","MX","NS","TXT"]:
        try:    out["dns"][rt] = [r.to_text() for r in res.resolve(host, rt)]
        except: out["dns"][rt] = []
    good(f"A={len(out['dns']['A'])}  MX={len(out['dns']['MX'])}  NS={len(out['dns']['NS'])}")

    # Subdomains
    info("Subdomains")
    def chk(sub):
        try:
            socket.setdefaulttimeout(2)
            socket.gethostbyname(f"{sub}.{host}")
            return f"{sub}.{host}"
        except: return None
    with ThreadPoolExecutor(THREADS) as ex:
        out["subdomains"] = sorted(filter(None, ex.map(chk, WORDLIST)))
    for s in out["subdomains"]: dim(s)
    good(f"Found {len(out['subdomains'])} subdomains")

    # Headers + Tech
    info("HTTP fingerprint")
    r = get(t["url"])
    if r:
        out["headers"] = dict(r.headers)
        body = r.text[:30_000] + str(r.headers)
        out["techs"] = [k for k,v in TECH.items() if re.search(v, body, re.I)]
        good(f"Tech: {', '.join(out['techs']) or 'none detected'}")
        out["status"] = r.status_code

    # Ports
    info(f"Port scan ({len(PORTS)} ports)")
    def chk_port(port):
        try:
            s = socket.socket(); s.settimeout(1.2)
            ok = s.connect_ex((host, port)) == 0
            s.close(); return port if ok else None
        except: return None
    with ThreadPoolExecutor(THREADS) as ex:
        for p in filter(None, ex.map(chk_port, PORTS)):
            entry = {"port":p, "service":PORTS[p]}
            out["ports"].append(entry)
            dim(f"{p}/tcp  {PORTS[p]}")
    out["ports"].sort(key=lambda x: x["port"])
    good(f"Open ports: {len(out['ports'])}")

    return out

# ═════════════════════════════════════════════════════════════════════════════
# PHASE 2 — CRAWL
# ═════════════════════════════════════════════════════════════════════════════
def crawl(t):
    rule("Crawl")
    host    = t["host"]
    base    = t["url"]
    visited = set(); urls = set(); js = set(); params = set()

    def resolve(src, href):
        if not href or href.startswith(("javascript:","mailto:","#","data:")):
            return None
        try:
            full = urljoin(src, href)
            p    = urlparse(full)
            if p.hostname != host: return None
            if any(p.path.lower().endswith(e) for e in
                   [".png",".jpg",".gif",".css",".ico",".svg",".woff",".mp4"]):
                return None
            return f"{p.scheme}://{p.netloc}{p.path}"
        except: return None

    def crawl_one(url):
        r = get(url)
        if not r or "html" not in r.headers.get("Content-Type",""): return []
        urls.add(url); kids = []
        soup = BeautifulSoup(r.text[:80_000], "html.parser")
        for a in soup.find_all(["a","link"], href=True):
            c = resolve(url, a["href"])
            if c: kids.append(c); urls.add(c)
        for s in soup.find_all("script", src=True):
            c = resolve(url, s["src"])
            if c: js.add(c)
        from urllib.parse import parse_qs
        for k in parse_qs(urlparse(url).query): params.add(k)
        for f in soup.find_all(["input","textarea"]):
            if f.get("name"): params.add(f["name"])
        return kids

    info("Crawling (depth 2)")
    queue = [base]; visited.add(base)
    for _ in range(2):
        nxt = []
        with ThreadPoolExecutor(THREADS) as ex:
            for kids in ex.map(crawl_one, queue):
                for k in kids:
                    if k not in visited: visited.add(k); nxt.append(k)
        queue = nxt[:40]

    # Probe interesting paths
    info("Probing paths")
    found = []
    def chk_path(path):
        url = base.rstrip("/") + path
        r   = get(url)
        if r and r.status_code not in (404,410):
            return {"url":url, "status":r.status_code}
        return None
    with ThreadPoolExecutor(THREADS) as ex:
        for res in filter(None, ex.map(chk_path, PATHS)):
            found.append(res); dim(f"{res['url']}  [{res['status']}]")

    good(f"URLs:{len(urls)}  JS:{len(js)}  Params:{len(params)}  Paths:{len(found)}")
    return {"urls":sorted(urls), "js":sorted(js),
            "params":sorted(params), "paths":found}

# ═════════════════════════════════════════════════════════════════════════════
# PHASE 3 — VULN CHECK
# ═════════════════════════════════════════════════════════════════════════════
def vulnscan(t):
    rule("Vulnerability Checks")
    base   = t["url"]
    hits   = []

    def add(sev, title, url=base, desc="", evidence="", cwe="", fix=""):
        finding(sev, title)
        hits.append({"severity":sev,"title":title,"url":url,
                     "description":desc,"evidence":evidence,"cwe":cwe,"remediation":fix})

    # — Security headers
    info("Security headers")
    r = get(base)
    if r:
        h = {k.lower():v for k,v in r.headers.items()}
        checks = [
            ("strict-transport-security", "Missing HSTS",         "medium", "CWE-319"),
            ("content-security-policy",   "Missing CSP",          "medium", "CWE-693"),
            ("x-frame-options",           "Missing X-Frame-Opt",  "medium", "CWE-1021"),
            ("x-content-type-options",    "Missing X-Content-Type","low",   "CWE-16"),
        ]
        for hdr, title, sev, cwe in checks:
            if hdr not in h:
                add(sev, title, cwe=cwe, fix=f"Add the {hdr} header.")
        if re.search(r'\d+\.\d+', h.get("server","")):
            add("low","Server Version Disclosed",evidence=h["server"],cwe="CWE-200")
        if h.get("x-powered-by"):
            add("info","X-Powered-By Disclosed",evidence=h["x-powered-by"],cwe="CWE-200")

    # — HTTPS
    info("HTTPS check")
    if t["scheme"] != "https":
        add("high","No HTTPS",desc="Site served over plain HTTP.",cwe="CWE-319",
            fix="Enable HTTPS and redirect HTTP traffic.")

    # — CORS
    info("CORS check")
    r = get(base, headers={"Origin":"https://evil.example.com"})
    if r:
        acao = r.headers.get("Access-Control-Allow-Origin","")
        if acao == "*":
            add("medium","Wildcard CORS (ACAO: *)",evidence="ACAO: *",cwe="CWE-942")
        elif "evil.example.com" in acao:
            add("high","Reflected CORS Origin",evidence=f"ACAO: {acao}",cwe="CWE-942")

    # — Sensitive files
    info("Sensitive file exposure")
    exposed = [
        ("/.env",        "critical","Env File Exposed"),
        ("/.git/HEAD",   "high",    "Git Directory Exposed"),
        ("/phpinfo.php", "high",    "PHPInfo Page Exposed"),
        ("/web.config",  "high",    "web.config Exposed"),
        ("/server-status","medium","Apache Status Exposed"),
    ]
    def chk_file(item):
        path,sev,title = item
        url = base.rstrip("/")+path
        r   = get(url)
        if r and r.status_code == 200:
            add(sev,title,url=url,evidence=f"HTTP 200",cwe="CWE-538",fix=f"Block {path}.")
    with ThreadPoolExecutor(THREADS) as ex: list(ex.map(chk_file, exposed))

    # — HTTP methods
    info("HTTP methods")
    try:
        r = SESSION.options(base, timeout=TIMEOUT, verify=False)
        allow = r.headers.get("Allow","")
        bad   = [m for m in ["TRACE","PUT","DELETE"] if m in allow]
        if bad:
            add("medium",f"Dangerous Methods Allowed: {', '.join(bad)}",
                evidence=f"Allow: {allow}",cwe="CWE-650")
    except: pass

    # — Basic injection probes
    info("Injection probes (SQLi / XSS / Redirect)")
    r = get(f"{base}?id=1'")
    if r and re.search(r"sql syntax|mysql_|ora-\d{4}|sqlite", r.text, re.I):
        add("high","SQL Injection (Error-Based)",url=f"{base}?id=1'",cwe="CWE-89",
            fix="Use parameterised queries.")

    px  = "<script>alert(1)</script>"
    r   = get(f"{base}?q={px}")
    if r and px in r.text:
        add("high","Reflected XSS",url=f"{base}?q=...",evidence="Payload reflected",
            cwe="CWE-79",fix="Encode output.")

    r = get(f"{base}?url=https://evil.example.com", allow_redirects=False)
    if r and r.status_code in (301,302,303,307,308):
        if "evil.example.com" in r.headers.get("Location",""):
            add("medium","Open Redirect",url=f"{base}?url=...",cwe="CWE-601")

    # — Nikto
    info("Nikto (if installed)")
    _nikto(t, add)

    # — Nuclei
    info("Nuclei (if installed)")
    _nuclei(t, add)

    # Deduplicate + sort
    seen   = set(); deduped = []
    order  = ["critical","high","medium","low","info"]
    for f in hits:
        k = f"{f['title']}|{f['url']}"
        if k not in seen: seen.add(k); deduped.append(f)
    deduped.sort(key=lambda x: order.index(x["severity"]) if x["severity"] in order else 9)

    grouped = {s:[f for f in deduped if f["severity"]==s] for s in order}
    counts  = {s:len(v) for s,v in grouped.items()}
    good(f"Critical:{counts['critical']}  High:{counts['high']}  "
         f"Medium:{counts['medium']}  Low:{counts['low']}  Info:{counts['info']}")
    return grouped


def _nikto(t, add):
    import shutil, subprocess, tempfile
    if not shutil.which("nikto"):
        dim("nikto not found — skipping"); return
    port = 443 if t["scheme"]=="https" else 80
    ssl  = ["-ssl"] if t["scheme"]=="https" else []
    tmp  = tempfile.mktemp(suffix=".txt")
    try:
        subprocess.run(["nikto","-h",t["host"],"-p",str(port),
                        "-output",tmp,"-Format","txt","-nointeractive",
                        "-timeout",str(TIMEOUT)]+ssl,
                       capture_output=True, timeout=180)
        for line in open(tmp, errors="ignore"):
            line = line.strip()
            if not line.startswith("+"): continue
            sev = "high" if re.search(r"osvdb|cve|inject|exec", line, re.I) else "info"
            add(sev, f"Nikto: {line[:72]}", tool="nikto")
    except Exception as e: dim(f"nikto error: {e}")


def _nuclei(t, add):
    import shutil, subprocess, tempfile
    if not shutil.which("nuclei"):
        dim("nuclei not found — skipping"); return
    tmp = tempfile.mktemp(suffix=".json")
    try:
        subprocess.run(["nuclei","-u",t["url"],"-o",tmp,"-j",
                        "-severity","info,low,medium,high,critical",
                        "-silent","-rate-limit","10","-timeout",str(TIMEOUT)],
                       capture_output=True, timeout=300)
        for line in open(tmp, errors="ignore"):
            try:
                d = json.loads(line)
                i = d.get("info",{})
                add(i.get("severity","info"), f"Nuclei: {i.get('name','')}",
                    url=d.get("matched-at",t["url"]),
                    desc=i.get("description",""), tool="nuclei")
            except: pass
    except Exception as e: dim(f"nuclei error: {e}")

# ═════════════════════════════════════════════════════════════════════════════
# REPORT
# ═════════════════════════════════════════════════════════════════════════════
def save_json(data, path):
    with open(path,"w") as f: json.dump(data, f, indent=2, default=str)

def save_html(data, path):
    t  = data["meta"]["target"]
    rc = data["recon"]; cr = data["crawl"]; vl = data["vulns"]
    counts  = {s:len(v) for s,v in vl.items()}
    total   = sum(counts.values())
    all_f   = [f for v in vl.values() for f in v]

    SC = {"critical":"#ff3b5c","high":"#ff6b35","medium":"#ffc300","low":"#2ecc71","info":"#555577"}

    def esc(s): return str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

    rows = "".join(f"""<tr>
      <td><span class="b" style="background:{SC.get(f['severity'],'#555')}">{f['severity'][:4].upper()}</span></td>
      <td>{esc(f['title'])}</td>
      <td class="mo s">{esc(f['url'])}</td>
      <td>{esc(f['description'][:90])}</td>
      <td class="s">{esc(f.get('cwe',''))}</td>
    </tr>""" for f in all_f)

    port_rows = "".join(f"<tr><td class='mo'>{p['port']}/tcp</td><td>{p['service']}</td></tr>"
                         for p in rc.get("ports",[]))
    dns_rows  = "".join(f"<tr><td class='mo s'>{rt}</td><td class='mo s'>{esc(v)}</td></tr>"
                         for rt,vals in rc.get("dns",{}).items() for v in vals)
    sub_li    = "".join(f"<li class='mo s'>{esc(s)}</li>" for s in rc.get("subdomains",[]))
    url_li    = "".join(f"<li class='mo s'>{esc(u)}</li>" for u in cr.get("urls",[])[:60])
    tech_b    = "".join(f"<span class='tc'>{esc(t2)}</span>" for t2 in rc.get("techs",[]))
    param_b   = "".join(f"<span class='tc'>{esc(p)}</span>" for p in cr.get("params",[])[:50])
    path_li   = "".join(f"<li class='mo s'>{esc(p['url'])} <span style='color:#555'>[{p['status']}]</span></li>"
                         for p in cr.get("paths",[]))

    dur = data["meta"].get("duration","?")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WebProbe — {esc(t['host'])}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;600&family=DM+Sans:wght@300;400;600;700&display=swap');
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#080810;color:#c8c8dc;font-family:'DM Sans',sans-serif;font-size:14px;line-height:1.65}}
.mo{{font-family:'Fira Code',monospace}} .s{{font-size:12px}} .dim{{color:#444}}
a{{color:#7c5cbf;text-decoration:none}}

header{{
  background:linear-gradient(160deg,#09090f 0%,#0e0820 60%,#09090f 100%);
  padding:44px 44px 32px; border-bottom:1px solid #141428;
  position:relative; overflow:hidden;
}}
header::after{{
  content:''; position:absolute; right:-80px; top:-80px;
  width:320px; height:320px; border-radius:50%;
  background:radial-gradient(circle,rgba(124,92,191,.12),transparent 70%);
  pointer-events:none;
}}
.logo{{font-family:'Fira Code',monospace;font-size:10px;letter-spacing:5px;
       text-transform:uppercase;color:#7c5cbf;margin-bottom:14px}}
h1{{font-size:26px;font-weight:700;color:#e8e8f8}}
h1 span{{color:#9d6fff}}
.hmeta{{font-family:'Fira Code',monospace;font-size:11px;color:#444;margin-top:10px}}

.statbar{{display:grid;grid-template-columns:repeat(5,1fr);gap:1px;
           background:#111122;border-bottom:1px solid #141428}}
.sc{{background:#0b0b18;padding:16px 12px;text-align:center}}
.sc .n{{font-size:24px;font-weight:700;font-family:'Fira Code',monospace;display:block}}
.sc .l{{font-size:10px;letter-spacing:1px;text-transform:uppercase;color:#444;margin-top:3px}}

.wrap{{max-width:1200px;margin:0 auto;padding:0 36px 56px}}
section{{margin-top:38px}}
h2{{font-size:14px;font-weight:600;letter-spacing:.8px;text-transform:uppercase;
    border-left:2px solid #7c5cbf;padding-left:12px;color:#b8b8d0;margin-bottom:14px}}
.card{{background:#0c0c1a;border:1px solid #141428;border-radius:6px;padding:16px 20px;margin-bottom:12px}}
.card.np{{padding:0;overflow:hidden}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
thead tr{{background:#0a0a16;border-bottom:1px solid #141428}}
th{{padding:8px 12px;text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:1px;color:#444;font-weight:600}}
tbody tr{{border-bottom:1px solid #111122}} tbody tr:hover{{background:#0e0e1e}}
td{{padding:8px 12px;vertical-align:top}}
.b{{display:inline-block;padding:2px 6px;border-radius:3px;font-size:10px;
    font-weight:700;font-family:'Fira Code',monospace;color:#000;letter-spacing:.5px}}
.tc{{display:inline-block;background:#12122a;border:1px solid #1a1a32;
     border-radius:4px;padding:3px 9px;font-size:12px;margin:2px;color:#9d6fff}}
ul{{list-style:none;padding:0}} ul li{{padding:4px 0;border-bottom:1px solid #0f0f1e;word-break:break-all}}
.g2{{display:grid;grid-template-columns:1fr 1fr;gap:18px}}
.g3{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:18px}}
.snum{{font-family:'Fira Code',monospace;font-size:22px;font-weight:600;display:block}}
footer{{text-align:center;color:#2a2a44;font-size:11px;padding:24px;
        border-top:1px solid #0f0f1e;margin-top:40px;font-family:'Fira Code',monospace}}
</style>
</head>
<body>
<header>
  <div class="logo">⬡ WebProbe</div>
  <h1>Security Report — <span>{esc(t['host'])}</span></h1>
  <div class="hmeta">
    IP: {esc(str(t.get('ip','?')))} &nbsp;|&nbsp;
    Scheme: {esc(t['scheme'])} &nbsp;|&nbsp;
    Scanned: {data['meta']['start_time'][:19]} &nbsp;|&nbsp;
    Duration: {dur}
  </div>
</header>

<div class="statbar">
  <div class="sc"><span class="n" style="color:#ff3b5c">{counts['critical']}</span><div class="l">Critical</div></div>
  <div class="sc"><span class="n" style="color:#ff6b35">{counts['high']}</span><div class="l">High</div></div>
  <div class="sc"><span class="n" style="color:#ffc300">{counts['medium']}</span><div class="l">Medium</div></div>
  <div class="sc"><span class="n" style="color:#2ecc71">{counts['low']}</span><div class="l">Low</div></div>
  <div class="sc"><span class="n" style="color:#7c5cbf">{total}</span><div class="l">Total</div></div>
</div>

<div class="wrap">

<section>
  <h2>Technologies Detected</h2>
  <div class="card">{tech_b or '<span style="color:#444">None detected</span>'}</div>
</section>

<section>
  <h2>Findings ({total})</h2>
  <div class="card np">
    <table>
      <thead><tr><th>Sev</th><th>Title</th><th>URL</th><th>Description</th><th>CWE</th></tr></thead>
      <tbody>{rows or '<tr><td colspan="5" style="text-align:center;color:#444;padding:22px">No findings</td></tr>'}</tbody>
    </table>
  </div>
</section>

<div class="g2">
<section>
  <h2>Recon</h2>

  <div class="g2" style="margin-bottom:12px">
    <div class="card" style="text-align:center">
      <span class="snum" style="color:#9d6fff">{len(rc.get('subdomains',[]))}</span>
      <div class="s dim">Subdomains</div>
    </div>
    <div class="card" style="text-align:center">
      <span class="snum" style="color:#9d6fff">{len(rc.get('ports',[]))}</span>
      <div class="s dim">Open Ports</div>
    </div>
  </div>

  <div class="card np">
    <table>
      <thead><tr><th>Type</th><th>DNS Record</th></tr></thead>
      <tbody>{dns_rows or '<tr><td colspan="2" style="color:#444;text-align:center;padding:12px">—</td></tr>'}</tbody>
    </table>
  </div>

  <div class="card np" style="margin-top:12px">
    <table>
      <thead><tr><th>Port</th><th>Service</th></tr></thead>
      <tbody>{port_rows or '<tr><td colspan="2" style="color:#444;text-align:center;padding:12px">None</td></tr>'}</tbody>
    </table>
  </div>

  <div style="margin-top:12px;font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#444;padding-left:4px;margin-bottom:6px">Subdomains</div>
  <div class="card"><ul>{sub_li or '<li style="color:#444">None found</li>'}</ul></div>
</section>

<section>
  <h2>Crawl</h2>

  <div class="g3" style="margin-bottom:12px">
    <div class="card" style="text-align:center">
      <span class="snum" style="color:#9d6fff">{len(cr.get('urls',[]))}</span>
      <div class="s dim">URLs</div>
    </div>
    <div class="card" style="text-align:center">
      <span class="snum" style="color:#9d6fff">{len(cr.get('params',[]))}</span>
      <div class="s dim">Params</div>
    </div>
    <div class="card" style="text-align:center">
      <span class="snum" style="color:#9d6fff">{len(cr.get('paths',[]))}</span>
      <div class="s dim">Paths</div>
    </div>
  </div>

  <div style="font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#444;padding-left:4px;margin-bottom:6px">Interesting Paths</div>
  <div class="card"><ul>{path_li or '<li style="color:#444">None found</li>'}</ul></div>

  <div style="margin-top:12px;font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#444;padding-left:4px;margin-bottom:6px">Parameters</div>
  <div class="card">{param_b or '<span style="color:#444">None</span>'}</div>

  <div style="margin-top:12px;font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#444;padding-left:4px;margin-bottom:6px">URLs (first 60)</div>
  <div class="card" style="max-height:240px;overflow-y:auto"><ul>{url_li}</ul></div>
</section>
</div>

</div>
<footer>webprobe · {esc(t['host'])} · {data['meta']['start_time'][:10]} · authorized use only</footer>
</body>
</html>"""
    with open(path,"w") as f: f.write(html)

# ═════════════════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════════════════
def main():
    ap = argparse.ArgumentParser(
        prog="webprobe",
        description="WebProbe — lightweight web recon & security checker",
        epilog="  python webprobe.py -t example.com\n  python webprobe.py -t 10.0.0.1 --html",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("-t","--target",  required=True, help="Domain, URL, or IP")
    ap.add_argument("--html",         action="store_true", help="Save HTML report")
    ap.add_argument("--out",          default="./reports",  help="Output folder")
    ap.add_argument("--skip-vuln",    action="store_true",  help="Skip vuln checks")
    ap.add_argument("--skip-crawl",   action="store_true",  help="Skip crawling")
    ap.add_argument("--threads",      type=int, default=12, help="Thread count")
    args = ap.parse_args()

    global THREADS
    THREADS = args.threads

    print(f"\n{CYN}  WebProbe{RST}  {DIM}lightweight web recon & security checker{RST}\n")

    target = parse(args.target)
    if not target:
        bad("Invalid target."); sys.exit(1)

    good(f"Target  → {target['url']}")
    if target["ip"]: good(f"IP      → {target['ip']}")

    t0 = datetime.now()
    os.makedirs(args.out, exist_ok=True)
    slug = target["host"].replace(".","_")
    ts   = t0.strftime("%Y%m%d_%H%M%S")

    rc = recon(target)
    cr = crawl(target)  if not args.skip_crawl else {}
    vl = vulnscan(target) if not args.skip_vuln  else {}

    dur = str(datetime.now() - t0).split(".")[0]

    data = {
        "meta":  {"target":target, "start_time":t0.isoformat(),
                  "end_time":datetime.now().isoformat(), "duration":dur},
        "recon": rc, "crawl": cr, "vulns": vl,
    }

    jp = os.path.join(args.out, f"webprobe_{slug}_{ts}.json")
    save_json(data, jp)

    hp = None
    if args.html:
        hp = os.path.join(args.out, f"webprobe_{slug}_{ts}.html")
        save_html(data, hp)

    total_v = sum(len(v) for v in vl.values() if isinstance(v,list))

    rule("Summary")
    print(f"  Subdomains  {len(rc.get('subdomains',[]))}")
    print(f"  Open ports  {len(rc.get('ports',[]))}")
    print(f"  URLs found  {len(cr.get('urls',[]))}")
    print(f"  Parameters  {len(cr.get('params',[]))}")
    print(f"  Findings    {total_v}")
    print(f"  Duration    {dur}")
    print(f"\n{GRN}[+]{RST} JSON  {jp}")
    if hp: print(f"{GRN}[+]{RST} HTML  {hp}")
    print()

if __name__ == "__main__":
    main()
