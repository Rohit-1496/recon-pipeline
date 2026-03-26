# ⚡ ReconPipeline

> Full automated recon pipeline for bug bounty hunters.
> Every phase threaded. Nothing left behind.

---

## What It Does

| Phase | Tools | Output |
|-------|-------|--------|
| 1. Subdomain Enum | subfinder, amass, assetfinder, findomain, crt.sh, wayback, github-subdomains, puredns, dnsx | `subdomains.txt` |
| 2. Live Probing | httpx (50 threads) | `live_hosts.json`, `interesting_hosts.json` |
| 3. Port Scanning | naabu (fast sweep) + nmap (deep per-host) | `open_ports.txt`, `port_scan_full.json` |
| 4. Endpoint Discovery | katana, gau, gospider, hakrawler, waybackurls, paramspider | `all_urls.txt`, `js_files.txt`, `parameters.txt`, `api_endpoints.txt`, `interesting.txt` |
| 5. JS Analysis | 50+ regex patterns + LinkFinder + jsluice | `secrets_critical.txt`, `secrets_all.json` |
| 6. CVE Matching | NVD API + Nuclei (9000+ templates) | `cve_matches.json` |
| 7. Report | HTML dashboard | `report.html` |

---

## Install

```bash
git clone https://github.com/Rohit-1496/recon-pipeline
cd recon-pipeline
sudo bash install.sh
bash
source ~/.bashrc
python3 -m venv venv
source venv/bin/activate
pip3 install -r requirements.txt
```

---

## Usage

```bash
# Basic recon
python3 recon.py -d example.com

# Custom output dir
python3 recon.py -d example.com -o /tmp/results

# Skip port scan (faster)
python3 recon.py -d example.com --skip-ports

# Only find subdomains
python3 recon.py -d example.com --only-subdomains

# Resume interrupted scan
python3 recon.py -d example.com --resume

# Run only JS analysis (if you already have js_files.txt)
python3 recon.py -d example.com --only-js

# Don't open browser at end
python3 recon.py -d example.com --no-browser
```

---

## Output Structure

```
results/example.com_20240101_120000/
├── subdomains.txt              ← All subdomains
├── live_hosts.json             ← Full httpx detail
├── live_urls.txt               ← Clean URL list
├── interesting_hosts.json      ← Takeover/misconfig flags
├── all_urls.txt                ← Every URL found
├── js_files.txt                ← JS URLs only
├── parameters.txt              ← URLs with parameters
├── endpoints_from_js.txt       ← Endpoints extracted from JS
├── open_ports.txt              ← host:port list
├── cve_matches.json            ← CVE + Nuclei findings
├── report.html                 ← Full interactive dashboard
├── recon.log                   ← Full run log
├── run_info.json               ← Run metadata + stats
├── ports/
│   ├── port_scan_full.json     ← Detailed nmap results
│   └── nmap_vulns.json         ← Script-detected vulns
├── endpoints/
│   ├── all_urls.txt
│   ├── js_files.txt
│   ├── parameters.txt
│   ├── api_endpoints.txt
│   └── interesting.txt
├── js/
│   ├── secrets_all.json
│   ├── secrets_critical.txt
│   ├── secrets_high.txt
│   └── secrets_medium.txt
└── cves/
    ├── cve_matches.json
    ├── cve_summary.txt
    └── nuclei_output.json
```

---

## Add API Keys (Optional but recommended)

Edit `config.yaml`:
```yaml
apis:
  shodan:     "YOUR_KEY"
  virustotal: "YOUR_KEY"
  github:     "YOUR_GITHUB_TOKEN"
  chaos:      "YOUR_KEY"
```

---

## Requirements

- Python 3.10+
- Go 1.20+
- Linux (Kali/Ubuntu/Debian recommended)
- 2GB+ RAM for large targets

---

## Legal

Only use on targets you have explicit permission to test.
Bug bounty programs, your own infrastructure, or lab environments only.
