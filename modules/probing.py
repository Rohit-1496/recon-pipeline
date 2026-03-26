"""
probing.py — Phase 2: Live Host Detection
Simple and reliable. Checks every subdomain.
Extracts maximum info from every live host.
"""

import subprocess
import json
import requests
import re
import concurrent.futures
import threading
from modules.utils import Logger, save_txt, save_json, run_cmd

lock = threading.Lock()

HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}


def check_single_host(subdomain: str) -> dict:
    """
    Check a single subdomain manually via requests.
    Returns full detail dict or None if dead.
    """
    result = None
    for scheme in ["https", "http"]:
        url = f"{scheme}://{subdomain}"
        try:
            r = requests.get(
                url, headers=HEADERS,
                timeout=10, verify=False,
                allow_redirects=True
            )
            # Extract title
            title = ""
            title_match = re.search(r'<title[^>]*>([^<]+)</title>', r.text, re.IGNORECASE)
            if title_match:
                title = title_match.group(1).strip()[:100]

            # Extract server
            server = r.headers.get("Server", "")

            # Security headers
            csp    = r.headers.get("Content-Security-Policy", "")
            hsts   = r.headers.get("Strict-Transport-Security", "")
            xfo    = r.headers.get("X-Frame-Options", "")
            xpb    = r.headers.get("X-Powered-By", "")
            cors   = r.headers.get("Access-Control-Allow-Origin", "")
            cookie = r.headers.get("Set-Cookie", "")
            ct     = r.headers.get("Content-Type", "")
            cl     = r.headers.get("Content-Length", "")

            # Final URL after redirects
            final_url = r.url

            result = {
                "subdomain":    subdomain,
                "url":          final_url,
                "scheme":       scheme,
                "status_code":  r.status_code,
                "title":        title,
                "server":       server,
                "content_type": ct,
                "content_length": cl,
                "final_url":    final_url,
                "redirected":   final_url != url,
                "headers": {
                    "csp":    csp,
                    "hsts":   hsts,
                    "x_frame_options": xfo,
                    "x_powered_by":    xpb,
                    "cors":   cors,
                    "cookie": cookie[:200] if cookie else "",
                },
                "tech":   [],
                "flags":  [],
            }
            break  # Got response, no need to try http if https worked
        except requests.exceptions.SSLError:
            # SSL failed, try http
            continue
        except Exception:
            continue

    return result


def detect_tech(host: dict) -> list:
    """Simple tech detection from headers and response."""
    tech = []
    server = (host.get("server") or "").lower()
    powered = (host.get("headers", {}).get("x_powered_by") or "").lower()
    ct = (host.get("content_type") or "").lower()

    if "nginx"   in server: tech.append("Nginx")
    if "apache"  in server: tech.append("Apache")
    if "iis"     in server: tech.append("IIS")
    if "tomcat"  in server: tech.append("Tomcat")
    if "cloudflare" in server: tech.append("Cloudflare")

    if "php"     in powered: tech.append("PHP")
    if "asp.net" in powered: tech.append("ASP.NET")
    if "express" in powered: tech.append("Express.js")

    return tech


def flag_issues(host: dict) -> list:
    """Auto-detect security issues."""
    flags  = []
    h      = host.get("headers", {})
    status = host.get("status_code", 0)
    cors   = h.get("cors", "")
    cookie = h.get("cookie", "")

    if not h.get("csp"):   flags.append("Missing Content-Security-Policy")
    if not h.get("hsts"):  flags.append("Missing HSTS")
    if not h.get("x_frame_options"): flags.append("Missing X-Frame-Options (Clickjacking risk)")
    if cors == "*":        flags.append("CORS wildcard (*) — open CORS misconfiguration")
    if status == 401:      flags.append("HTTP 401 — auth required, test for bypass")
    if status == 403:      flags.append("HTTP 403 — forbidden, test for bypass")
    if cookie and "httponly" not in cookie.lower():
        flags.append("Cookie missing HttpOnly flag")
    if cookie and "secure" not in cookie.lower():
        flags.append("Cookie missing Secure flag")
    if h.get("x_powered_by"):
        flags.append(f"Technology disclosed via X-Powered-By: {h['x_powered_by']}")

    return flags


def run_httpx_on_file(subdomains_file: str, threads: int, log: Logger) -> list:
    """
    Run httpx with only reliable flags that work on all versions.
    Parse JSON output.
    """
    log.info("Running httpx on all subdomains...")

    # Test which flags httpx supports
    _, help_out, _ = run_cmd(["httpx", "-h"], timeout=10)

    cmd = [
        "httpx",
        "-l",            subdomains_file,
        "-status-code",
        "-title",
        "-web-server",
        "-tech-detect",
        "-threads",      str(threads),
        "-timeout",      "10",
        "-retries",      "2",
        "-follow-redirects",
        "-json",
        "-silent",
    ]

    # Only add flags if httpx version supports them
    if "-ip" in help_out:
        cmd.append("-ip")
    if "-cname" in help_out:
        cmd.append("-cname")
    if "-content-length" in help_out:
        cmd.append("-content-length")
    if "-cdn" in help_out:
        cmd.append("-cdn")

    _, stdout, stderr = run_cmd(cmd, timeout=600)

    if stderr and len(stderr) > 10:
        log.warn(f"httpx stderr: {stderr[:200]}")

    hosts = []
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        try:
            hosts.append(json.loads(line))
        except:
            pass

    log.success(f"httpx → {len(hosts)} live hosts")
    return hosts


def probe_live_hosts(subdomains_file: str, output_dir: str,
                     config: dict, log: Logger) -> list:
    log.phase(2, "LIVE HOST PROBING")

    threads = config.get("threads", {}).get("httpx_probing", 50)

    # Load subdomains
    with open(subdomains_file) as f:
        subdomains = [l.strip() for l in f if l.strip()]

    log.info(f"Checking {len(subdomains)} subdomains for live hosts...")

    # ── Step 1: httpx bulk scan ───────────────────────────────────────────────
    httpx_results = run_httpx_on_file(subdomains_file, threads, log)

    # Build a set of what httpx found alive
    httpx_live = {
        h.get("input", h.get("url", "")).replace("https://","").replace("http://","").rstrip("/")
        for h in httpx_results
    }

    # ── Step 2: Manual check for any httpx missed ────────────────────────────
    missed = [s for s in subdomains if s not in httpx_live]
    log.info(f"Manually checking {len(missed)} subdomains httpx may have missed...")

    manual_results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
        futures = {ex.submit(check_single_host, s): s for s in missed}
        for future in concurrent.futures.as_completed(futures):
            try:
                r = future.result()
                if r:
                    manual_results.append(r)
            except:
                pass

    log.success(f"Manual check found {len(manual_results)} additional live hosts")

    # ── Merge all live hosts ──────────────────────────────────────────────────
    all_live = []

    # Process httpx results
    for h in httpx_results:
        url   = h.get("url", "")
        entry = {
            "subdomain":    h.get("input", url.replace("https://","").replace("http://","")),
            "url":          url,
            "status_code":  h.get("status_code", 0),
            "title":        h.get("title", ""),
            "server":       h.get("webserver", ""),
            "tech":         h.get("tech", []) or [],
            "ip":           h.get("host", ""),
            "cname":        h.get("cname", ""),
            "cdn":          h.get("cdn", False),
            "headers":      {},
            "flags":        [],
            "source":       "httpx",
        }
        entry["tech"] += detect_tech(entry)
        entry["flags"] = flag_issues(entry)
        all_live.append(entry)

    # Add manual results
    for h in manual_results:
        h["tech"] += detect_tech(h)
        h["flags"] = flag_issues(h)
        h["source"] = "manual"
        all_live.append(h)

    # ── Save outputs ──────────────────────────────────────────────────────────
    save_json(f"{output_dir}/live_hosts.json", all_live)

    # Clean URL list
    live_urls = sorted(set(h["url"] for h in all_live if h.get("url")))
    save_txt(f"{output_dir}/live_urls.txt", live_urls)

    # Interesting flags
    flagged = [h for h in all_live if h.get("flags")]
    save_json(f"{output_dir}/interesting_hosts.json", flagged)

    # Tech inventory
    tech_map = {}
    for h in all_live:
        for t in h.get("tech", []):
            tech_map.setdefault(str(t), []).append(h["url"])
    save_json(f"{output_dir}/tech_inventory.json", tech_map)

    log.stat("Total live hosts",     len(all_live))
    log.stat("Hosts with flags",     len(flagged))
    log.stat("Technologies found",   len(tech_map))

    return all_live
