# ⬡ WebProbe

Lightweight web recon & security checker. One file, no bloat.

## Install

```bash
pip install -r requirements.txt
```

## Run

```bash
python webprobe.py -t example.com          # basic
python webprobe.py -t example.com --html   # + HTML report
python webprobe.py -t 192.168.1.1 --skip-crawl
python webprobe.py -t example.com --threads 20 --html
```

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-t` | — | Target (required) |
| `--html` | off | Generate HTML report |
| `--out` | `./reports` | Output directory |
| `--threads` | 12 | Thread count |
| `--skip-crawl` | off | Skip web crawl |
| `--skip-vuln` | off | Skip vuln checks |

## What it checks

**Recon** — DNS records, subdomain enum, HTTP fingerprint, tech detection, port scan  
**Crawl** — BFS crawl (depth 2), JS files, parameters, interesting paths  
**Vulns** — Security headers, HTTPS, CORS, info disclosure, HTTP methods, SQLi, XSS, open redirect, Nikto, Nuclei  

Nikto and Nuclei are used automatically if installed; skipped silently if not.

## Output

```
reports/webprobe_<host>_<timestamp>.json
reports/webprobe_<host>_<timestamp>.html   (with --html)
```

---
*Only scan targets you are authorized to test.*
