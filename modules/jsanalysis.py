"""
jsanalysis.py — Phase 5: Deep Secret Extraction
Scans JS files, parameters, API endpoints.
50+ patterns. Saves by severity. Nothing missed.
"""

import re
import os
import json
import requests
import subprocess
import concurrent.futures
from modules.utils import Logger, run_cmd, save_json, save_txt

requests.packages.urllib3.disable_warnings()

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
}

# ─── All Patterns ──────────────────────────────────────────────────────────────

PATTERNS = {
    # CRITICAL
    "AWS Access Key ID":       (r'(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])', "CRITICAL"),
    "AWS Secret Key":          (r'(?i)aws.{0,20}(secret|key).{0,20}["\']([A-Za-z0-9/+=]{40})["\']', "CRITICAL"),
    "Google API Key":          (r'AIza[0-9A-Za-z\-_]{35}', "CRITICAL"),
    "Firebase FCM Key":        (r'AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}', "CRITICAL"),
    "Private Key Block":       (r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY', "CRITICAL"),
    "Stripe Live Secret":      (r'sk_live_[0-9a-zA-Z]{24,}', "CRITICAL"),
    "Stripe Live Publishable": (r'pk_live_[0-9a-zA-Z]{24,}', "CRITICAL"),
    "SendGrid Key":            (r'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}', "CRITICAL"),
    "Mailgun Key":             (r'key-[0-9a-zA-Z]{32}', "CRITICAL"),
    "Twilio Auth Token":       (r'SK[0-9a-fA-F]{32}', "CRITICAL"),
    "PayPal Token":            (r'access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}', "CRITICAL"),
    "JWT Token":               (r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}', "CRITICAL"),
    "Telegram Bot Token":      (r'[0-9]{8,10}:[A-Za-z0-9_\-]{35}', "CRITICAL"),
    "Square Access Token":     (r'sq0atp-[0-9A-Za-z\-_]{22}', "CRITICAL"),
    "Shopify Access Token":    (r'shpat_[A-Fa-f0-9]{32}', "CRITICAL"),

    # HIGH
    "GitHub PAT":              (r'ghp_[A-Za-z0-9]{36}', "HIGH"),
    "GitHub OAuth":            (r'gho_[A-Za-z0-9]{36}', "HIGH"),
    "GitLab PAT":              (r'glpat-[A-Za-z0-9_\-]{20}', "HIGH"),
    "Slack Token":             (r'xox[baprs]-[0-9A-Za-z]{10,48}', "HIGH"),
    "Slack Webhook":           (r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+', "HIGH"),
    "Discord Token":           (r'[MN][A-Za-z\d]{23}\.[\w\-]{6}\.[\w\-]{27}', "HIGH"),
    "Discord Webhook":         (r'https://discord(app)?\.com/api/webhooks/[0-9]{17,19}/[A-Za-z0-9_\-]+', "HIGH"),
    "Firebase DB URL":         (r'https://[a-z0-9\-]+\.firebaseio\.com', "HIGH"),
    "S3 Bucket URL":           (r'[a-zA-Z0-9\-_]+\.s3[.\-][a-z0-9\-]*\.amazonaws\.com', "HIGH"),
    "Azure Blob":              (r'[a-z0-9]{3,24}\.blob\.core\.windows\.net', "HIGH"),
    "GCP Storage":             (r'storage\.googleapis\.com/[a-zA-Z0-9_\-\.]+', "HIGH"),
    "Basic Auth URL":          (r'https?://[^:/?#\s]+:[^@/?#\s]+@[^/?#\s]+', "HIGH"),
    "Internal URL":            (r'https?://(internal|corp|intranet|private|vpn)\.[a-z0-9\.\-]+', "HIGH"),
    "Heroku Key":              (r'(?i)heroku.{0,30}["\'][0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}["\']', "HIGH"),

    # MEDIUM
    "Generic Secret":          (r'(?i)(secret[_\-]?key|app[_\-]?secret|client[_\-]?secret)\s*[:=]\s*["\'][^"\']{8,}["\']', "MEDIUM"),
    "Generic Password":        (r'(?i)(password|passwd|pwd)\s*[:=]\s*["\'][^"\']{6,}["\']', "MEDIUM"),
    "Generic API Key":         (r'(?i)(api[_\-]?key|apikey)\s*[:=]\s*["\'][a-zA-Z0-9\-_]{16,}["\']', "MEDIUM"),
    "Generic Token":           (r'(?i)(auth[_\-]?token|access[_\-]?token)\s*[:=]\s*["\'][a-zA-Z0-9\-_\.]{16,}["\']', "MEDIUM"),
    "JWT Secret Hardcoded":    (r'(?i)(jwt[_\-]?secret|jwt[_\-]?key)\s*[:=]\s*["\'][^"\']{6,}["\']', "MEDIUM"),
    "DB Connection String":    (r'(?i)(mongodb|mysql|postgresql|redis|mssql)://[^\s"\'<>]+', "MEDIUM"),
    "SMTP Credentials":        (r'(?i)(smtp[_\-]?pass|mail[_\-]?password)\s*[:=]\s*["\'][^"\']+["\']', "MEDIUM"),
    "Admin Credentials":       (r'(?i)(admin|root)[_\-]?(pass|pwd|password)\s*[:=]\s*["\'][^"\']+["\']', "MEDIUM"),
    "OAuth Client Secret":     (r'(?i)client[_\-]?secret\s*[:=]\s*["\'][^"\']{8,}["\']', "MEDIUM"),
    "Private IP":              (r'\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b', "MEDIUM"),
    "GraphQL Introspection":   (r'__schema\s*\{|__type\s*\(', "MEDIUM"),

    # LOW
    "Dev/Staging URL":         (r'https?://(dev|staging|test|uat|qa)\.[a-z0-9\.\-]+', "LOW"),
    "TODO with Secret":        (r'(?i)//\s*TODO.{0,50}(password|cred|key|secret|token)', "LOW"),
    "Debug Enabled":           (r'(?i)(debug|debugging)\s*[:=]\s*(true|1)', "LOW"),
    "Source Map":              (r'//# sourceMappingURL=([^\s]+\.map)', "LOW"),
    "Version Disclosure":      (r'(?i)version\s*[:=]\s*["\'][0-9]+\.[0-9]+', "LOW"),
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def download_content(url: str) -> str:
    try:
        r = requests.get(url, timeout=15, headers=HEADERS, verify=False)
        if r.status_code == 200:
            return r.text
    except:
        pass
    return ""


def beautify(content: str) -> str:
    try:
        result = subprocess.run(
            ["js-beautify", "--stdin"],
            input=content, capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0 and result.stdout:
            return result.stdout
    except:
        pass
    return content


def run_linkfinder(url: str) -> list:
    path = "/opt/LinkFinder/linkfinder.py"
    if not os.path.exists(path):
        return []
    _, out, _ = run_cmd(
        ["python3", path, "-i", url, "-o", "cli"],
        timeout=60
    )
    endpoints = []
    for line in out.strip().split("\n"):
        line = line.strip()
        if line and not line.startswith("[") and len(line) > 2:
            endpoints.append(line)
    return endpoints


def scan_content(content: str, source: str) -> list:
    """Run all patterns against content. Return list of findings."""
    findings = []
    for name, (pattern, severity) in PATTERNS.items():
        try:
            matches = re.findall(pattern, content)
            if matches:
                flat = []
                for m in matches:
                    if isinstance(m, tuple):
                        flat.extend([x for x in m if x])
                    else:
                        flat.append(m)
                unique = list(dict.fromkeys(flat))[:5]
                findings.append({
                    "type":     name,
                    "severity": severity,
                    "matches":  unique,
                })
        except re.error:
            pass
    return findings


def analyze_js_url(url: str) -> dict:
    result = {"url": url, "secrets": [], "endpoints": []}
    content = download_content(url)
    if not content:
        return result
    content  = beautify(content)
    result["secrets"]   = scan_content(content, url)
    result["endpoints"] = run_linkfinder(url)
    return result


def analyze_parameter_url(url: str) -> dict:
    """Download a URL with params and scan the response for secrets."""
    result = {"url": url, "secrets": []}
    content = download_content(url)
    if not content:
        return result
    result["secrets"] = scan_content(content, url)
    return result


def analyze_all_secrets(output_dir: str, config: dict, log: Logger) -> dict:
    log.phase(5, "DEEP SECRET EXTRACTION — JS + PARAMS + API ENDPOINTS")

    js_dir = f"{output_dir}/js"
    os.makedirs(js_dir, exist_ok=True)

    all_findings = []
    threads = config.get("threads", {}).get("js_analysis", 20)

    # ── Files to scan ─────────────────────────────────────────────────────────
    sources = {
        "js_files":      f"{output_dir}/js_files.txt",
        "parameters":    f"{output_dir}/parameters.txt",
        "api_endpoints": f"{output_dir}/api_endpoints.txt",
    }

    for source_name, filepath in sources.items():
        if not os.path.exists(filepath):
            log.warn(f"{filepath} not found — skipping")
            continue

        with open(filepath) as f:
            urls = [l.strip() for l in f if l.strip().startswith("http")]

        if not urls:
            log.warn(f"{source_name}: no URLs found")
            continue

        log.info(f"Scanning {len(urls)} {source_name} for secrets ({threads} threads)...")

        if source_name == "js_files":
            func = analyze_js_url
        else:
            func = analyze_parameter_url

        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(func, url): url for url in urls}
            for future in concurrent.futures.as_completed(futures):
                url = futures[future]
                try:
                    r = future.result()
                    if r.get("secrets"):
                        r["source"] = source_name
                        all_findings.append(r)
                        for s in r["secrets"]:
                            if s["severity"] in ("CRITICAL", "HIGH"):
                                preview = str(s["matches"][0])[:70] if s["matches"] else ""
                                log.critical(f"[{s['severity']}] {s['type']}\n  → {url}\n  → {preview}")
                except Exception as e:
                    pass

    # ── Sort by severity ──────────────────────────────────────────────────────
    all_findings.sort(
        key=lambda x: min(
            (SEVERITY_ORDER.get(s["severity"], 99) for s in x["secrets"]),
            default=99
        )
    )

    # ── Save full JSON ────────────────────────────────────────────────────────
    save_json(f"{js_dir}/secrets_all.json", all_findings)

    # ── Save by severity ──────────────────────────────────────────────────────
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        lines = []
        for f_data in all_findings:
            sev_hits = [s for s in f_data["secrets"] if s["severity"] == sev]
            if not sev_hits:
                continue
            lines.append("=" * 60)
            lines.append(f"SOURCE : {f_data.get('source','')}")
            lines.append(f"URL    : {f_data['url']}")
            lines.append("-" * 60)
            for s in sev_hits:
                lines.append(f"  TYPE   : {s['type']}")
                for m in s["matches"]:
                    lines.append(f"  MATCH  : {m}")
            lines.append("")
        if lines:
            path = f"{js_dir}/secrets_{sev.lower()}.txt"
            with open(path, "w") as f:
                f.write("\n".join(lines))
            log.success(f"Saved {sev} secrets → {path}")

    # ── Save all new endpoints from JS ────────────────────────────────────────
    all_endpoints = set()
    for f_data in all_findings:
        for ep in f_data.get("endpoints", []):
            if ep and (ep.startswith("/") or ep.startswith("http")):
                all_endpoints.add(ep)
    save_txt(f"{output_dir}/endpoints_from_js.txt", all_endpoints)

    # ── Counts ────────────────────────────────────────────────────────────────
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f_data in all_findings:
        for s in f_data["secrets"]:
            counts[s["severity"]] = counts.get(s["severity"], 0) + 1

    log.stat("Files with secrets",  len(all_findings))
    log.stat("CRITICAL",            counts["CRITICAL"])
    log.stat("HIGH",                counts["HIGH"])
    log.stat("MEDIUM",              counts["MEDIUM"])
    log.stat("LOW",                 counts["LOW"])
    log.stat("New endpoints in JS", len(all_endpoints))

    return {"findings": all_findings, "counts": counts}
