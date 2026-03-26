"""
endpoints.py — Phase 4: Endpoint Discovery
Crawls every live host one by one.
Extracts URLs, JS files, parameters, API endpoints into separate files.
"""

import os
import re
import subprocess
from urllib.parse import urlparse, parse_qs
from modules.utils import Logger, run_cmd, save_txt, load_json

MEDIA_EXT = {
    ".png",".jpg",".jpeg",".gif",".svg",".ico",
    ".woff",".woff2",".ttf",".eot",".mp4",".mp3",
    ".zip",".gz",".pdf",".tar",".avi",".mov"
}

INTERESTING = [
    "/admin","/login","/signin","/signup","/dashboard","/portal",
    "/panel","/manage","/api/","/v1/","/v2/","/v3/","/rest/",
    "/graphql","/swagger","/openapi","/docs","/api-docs",
    "/actuator","/metrics","/health","/status","/info",
    "/.env","/.git","/.svn","/.htaccess","/.htpasswd",
    "/backup","/bak","/old","/archive","/config","/conf",
    "/settings","/setup","/install","/upload","/uploads",
    "/internal","/private","/secret","/debug","/test","/dev/",
    "/phpinfo","/wp-admin","/wp-login","/server-status",
    "/oauth","/token","/auth","/sso","/reset","/forgot",
    "/console","/shell","/cgi-bin","/jenkins","/phpmyadmin",
]


def crawl_with_katana(url: str, log: Logger) -> set:
    _, out, err = run_cmd([
        "katana", "-u", url,
        "-depth",  "5",
        "-jc",          # extract from JS
        "-c",   "20",
        "-kf",  "all",
        "-silent"
    ], timeout=300)
    if err and "error" in err.lower():
        log.warn(f"katana error on {url}: {err[:100]}")
    urls = set()
    for line in out.strip().split("\n"):
        line = line.strip()
        if line.startswith("http"):
            urls.add(line)
    return urls


def crawl_with_gospider(url: str, log: Logger) -> set:
    _, out, _ = run_cmd([
        "gospider", "-s", url,
        "-c", "20", "-d", "4",
        "--js", "--sitemap", "--robots", "-q"
    ], timeout=300)
    urls = set()
    for match in re.findall(r'https?://[^\s\'"<>]+', out):
        urls.add(match.rstrip(".,;)"))
    return urls


def crawl_with_hakrawler(url: str, log: Logger) -> set:
    urls = set()
    try:
        proc = subprocess.run(
            ["hakrawler", "-d", "4", "-plain", "-js", "-u"],
            input=url + "\n",
            capture_output=True, text=True, timeout=180
        )
        for line in proc.stdout.strip().split("\n"):
            line = line.strip()
            if line.startswith("http"):
                urls.add(line)
    except Exception as e:
        log.warn(f"hakrawler error: {e}")
    return urls


def fetch_gau(domain: str, log: Logger) -> set:
    _, out, _ = run_cmd([
        "gau", domain,
        "--threads", "10",
        "--blacklist", "png,jpg,gif,svg,ico,woff,ttf,eot,mp4,mp3"
    ], timeout=300)
    urls = set()
    for line in out.strip().split("\n"):
        if line.strip().startswith("http"):
            urls.add(line.strip())
    return urls


def fetch_waybackurls(domain: str, log: Logger) -> set:
    _, out, _ = run_cmd(["waybackurls", domain], timeout=180)
    urls = set()
    for line in out.strip().split("\n"):
        if line.strip().startswith("http"):
            urls.add(line.strip())
    return urls


def run_paramspider(domain: str, log: Logger) -> set:
    path = "/opt/ParamSpider/paramspider.py"
    if not os.path.exists(path):
        return set()
    _, out, _ = run_cmd(
        ["python3", path, "-d", domain, "--quiet"],
        timeout=180
    )
    urls = set()
    for m in re.findall(r'https?://[^\s]+', out):
        urls.add(m.strip())
    return urls


def separate_urls(all_urls: set, domain: str) -> dict:
    """
    Split into:
    - all_urls
    - js_files
    - parameters (URLs with ?param=value)
    - api_endpoints
    - interesting_paths
    - images_media (skip)
    """
    buckets = {
        "all_urls":       set(),
        "js_files":       set(),
        "parameters":     set(),
        "api_endpoints":  set(),
        "interesting":    set(),
        "images_media":   set(),
    }

    for url in all_urls:
        if not url or not url.startswith("http"):
            continue

        parsed = urlparse(url)

        # Only keep in-scope URLs
        if domain not in parsed.netloc:
            continue

        path  = parsed.path.lower()
        query = parsed.query
        ext   = os.path.splitext(path)[1].lower()

        buckets["all_urls"].add(url)

        # JS files
        if path.endswith(".js") or ".js?" in path or ".js#" in path:
            buckets["js_files"].add(url)

        # Parameters — URLs with query strings
        if query:
            buckets["parameters"].add(url)

        # API endpoints
        if re.search(r'/(api|v\d+|rest|graphql|json|rpc|service|endpoint)(/|$|\?)', path):
            buckets["api_endpoints"].add(url)

        # Interesting paths
        for pat in INTERESTING:
            if pat in path:
                buckets["interesting"].add(url)
                break

        # Media
        if ext in MEDIA_EXT:
            buckets["images_media"].add(url)

    return buckets


def discover_endpoints(live_hosts: list, domain: str,
                       output_dir: str, config: dict, log: Logger) -> dict:
    log.phase(4, "ENDPOINT DISCOVERY — ALL LIVE HOSTS ONE BY ONE")

    endpoints_dir = f"{output_dir}/endpoints"
    os.makedirs(endpoints_dir, exist_ok=True)

    all_urls = set()

    # ── Per-host crawling ─────────────────────────────────────────────────────
    for i, host in enumerate(live_hosts, 1):
        url = host.get("url", "")
        if not url:
            continue

        log.info(f"[{i}/{len(live_hosts)}] Crawling {url}...")

        before = len(all_urls)

        # Run each crawler
        k = crawl_with_katana(url, log)
        all_urls.update(k)
        log.info(f"  katana: {len(k)} urls")

        g = crawl_with_gospider(url, log)
        all_urls.update(g)
        log.info(f"  gospider: {len(g)} urls")

        h = crawl_with_hakrawler(url, log)
        all_urls.update(h)
        log.info(f"  hakrawler: {len(h)} urls")

        added = len(all_urls) - before
        log.success(f"  {url} → +{added} new URLs | total: {len(all_urls)}")

    # ── Domain-level passive tools ────────────────────────────────────────────
    log.info("Running passive tools (gau, waybackurls, paramspider)...")

    g = fetch_gau(domain, log)
    all_urls.update(g)
    log.success(f"gau → {len(g)} URLs")

    w = fetch_waybackurls(domain, log)
    all_urls.update(w)
    log.success(f"waybackurls → {len(w)} URLs")

    p = run_paramspider(domain, log)
    all_urls.update(p)
    log.success(f"paramspider → {len(p)} URLs")

    log.info(f"Total raw URLs: {len(all_urls)} — categorizing...")

    # ── Separate into categories ──────────────────────────────────────────────
    buckets = separate_urls(all_urls, domain)

    # Save each category to its own file
    for name, urls in buckets.items():
        filepath = f"{endpoints_dir}/{name}.txt"
        save_txt(filepath, urls)
        log.stat(name, len(urls))

    # Also save at top level for other phases
    save_txt(f"{output_dir}/all_urls.txt",       buckets["all_urls"])
    save_txt(f"{output_dir}/js_files.txt",       buckets["js_files"])
    save_txt(f"{output_dir}/parameters.txt",     buckets["parameters"])
    save_txt(f"{output_dir}/api_endpoints.txt",  buckets["api_endpoints"])

    return buckets
