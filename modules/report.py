"""
report.py — Phase 7: Plain Text Report Generator
All findings in one /report folder.
One file per category. Clean terminal summary.
"""

import os
import json
from datetime import datetime
from modules.utils import Logger, load_json, Colors


def generate_report(domain: str, output_dir: str,
                    stats: dict, log: Logger) -> str:
    log.phase(7, "GENERATING TEXT REPORTS")

    report_dir = f"{output_dir}/report"
    os.makedirs(report_dir, exist_ok=True)

    # ── Load all data ─────────────────────────────────────────────────────────
    live_hosts  = load_json(f"{output_dir}/live_hosts.json") or []
    interesting = load_json(f"{output_dir}/interesting_hosts.json") or []
    port_data   = load_json(f"{output_dir}/ports/port_scan_full.json") or {}
    cve_data    = load_json(f"{output_dir}/cve_matches.json") or {}
    js_data     = load_json(f"{output_dir}/js/secrets_all.json") or []

    all_cves    = cve_data.get("cves", [])
    nuclei      = cve_data.get("nuclei_findings", [])

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ─────────────────────────────────────────────────────────────────────────
    # 1. summary.txt
    # ─────────────────────────────────────────────────────────────────────────
    with open(f"{report_dir}/summary.txt", "w") as f:
        f.write("=" * 60 + "\n")
        f.write(f"  RECON REPORT — {domain.upper()}\n")
        f.write(f"  Generated : {ts}\n")
        f.write(f"  Output    : {output_dir}\n")
        f.write("=" * 60 + "\n\n")
        f.write("SUMMARY\n")
        f.write("-" * 40 + "\n")
        for k, v in stats.items():
            f.write(f"  {k:<30} {v}\n")
        f.write("\n")
        f.write("REPORT FILES\n")
        f.write("-" * 40 + "\n")
        files = [
            "01_subdomains.txt",
            "02_live_hosts.txt",
            "03_open_ports.txt",
            "04_interesting_flags.txt",
            "05_endpoints_all.txt",
            "06_js_files.txt",
            "07_parameters.txt",
            "08_api_endpoints.txt",
            "09_secrets_critical.txt",
            "10_secrets_high.txt",
            "11_secrets_medium.txt",
            "12_secrets_low.txt",
            "13_cve_findings.txt",
            "14_nuclei_findings.txt",
            "summary.txt",
        ]
        for fn in files:
            f.write(f"  {report_dir}/{fn}\n")

    # ─────────────────────────────────────────────────────────────────────────
    # 2. 01_subdomains.txt
    # ─────────────────────────────────────────────────────────────────────────
    subs_src = f"{output_dir}/subdomains.txt"
    if os.path.exists(subs_src):
        with open(subs_src) as s, open(f"{report_dir}/01_subdomains.txt", "w") as d:
            content = s.read()
            d.write(f"# SUBDOMAINS — {domain}\n")
            d.write(f"# Total: {len(content.strip().splitlines())}\n\n")
            d.write(content)

    # ─────────────────────────────────────────────────────────────────────────
    # 3. 02_live_hosts.txt
    # ─────────────────────────────────────────────────────────────────────────
    with open(f"{report_dir}/02_live_hosts.txt", "w") as f:
        f.write(f"# LIVE HOSTS — {domain}\n")
        f.write(f"# Total: {len(live_hosts)}\n\n")
        f.write(f"{'URL':<50} {'STATUS':<8} {'TITLE':<40} {'SERVER':<25} {'TECH'}\n")
        f.write("-" * 160 + "\n")
        for h in sorted(live_hosts, key=lambda x: x.get("status_code", 0)):
            url    = h.get("url", "")[:49]
            status = str(h.get("status_code", ""))
            title  = (h.get("title", "") or "")[:39]
            server = (h.get("server", "") or "")[:24]
            tech   = ", ".join(str(t) for t in (h.get("tech", []) or []))[:60]
            f.write(f"{url:<50} {status:<8} {title:<40} {server:<25} {tech}\n")

    # ─────────────────────────────────────────────────────────────────────────
    # 4. 03_open_ports.txt
    # ─────────────────────────────────────────────────────────────────────────
    with open(f"{report_dir}/03_open_ports.txt", "w") as f:
        f.write(f"# OPEN PORTS — {domain}\n\n")
        for host, data in port_data.items():
            services = data.get("services", [])
            if not services:
                continue
            f.write(f"\n[HOST] {host}\n")
            f.write("-" * 50 + "\n")
            for svc in services:
                f.write(
                    f"  {svc.get('port',''):<6} {svc.get('protocol','tcp'):<5} "
                    f"{svc.get('service',''):<15} {svc.get('product','')} "
                    f"{svc.get('version','')}\n"
                )
            vulns = data.get("vulns", [])
            if vulns:
                f.write(f"  [!] VULNERABILITIES:\n")
                for v in vulns:
                    f.write(f"      [{v['severity']}] {v['pattern']}\n")

    # ─────────────────────────────────────────────────────────────────────────
    # 5. 04_interesting_flags.txt
    # ─────────────────────────────────────────────────────────────────────────
    with open(f"{report_dir}/04_interesting_flags.txt", "w") as f:
        f.write(f"# INTERESTING FLAGS — {domain}\n")
        f.write(f"# Total: {len(interesting)}\n\n")
        for item in interesting:
            f.write(f"URL   : {item.get('url','')}\n")
            f.write(f"STATUS: {item.get('status_code','')}\n")
            for flag in item.get("flags", []):
                f.write(f"  [!] {flag}\n")
            f.write("\n")

    # ─────────────────────────────────────────────────────────────────────────
    # 6-8. Endpoints files — copy from endpoints dir
    # ─────────────────────────────────────────────────────────────────────────
    endpoint_map = {
        "all_urls":      "05_endpoints_all.txt",
        "js_files":      "06_js_files.txt",
        "parameters":    "07_parameters.txt",
        "api_endpoints": "08_api_endpoints.txt",
    }
    for key, report_file in endpoint_map.items():
        src = f"{output_dir}/endpoints/{key}.txt"
        if not os.path.exists(src):
            src = f"{output_dir}/{key}.txt"
        if os.path.exists(src):
            with open(src) as s:
                lines = s.read().strip().splitlines()
            with open(f"{report_dir}/{report_file}", "w") as d:
                d.write(f"# {key.upper().replace('_',' ')} — {domain}\n")
                d.write(f"# Total: {len(lines)}\n\n")
                d.write("\n".join(sorted(lines)))

    # ─────────────────────────────────────────────────────────────────────────
    # 9-12. Secrets files — copy from js dir
    # ─────────────────────────────────────────────────────────────────────────
    sev_map = {
        "critical": "09_secrets_critical.txt",
        "high":     "10_secrets_high.txt",
        "medium":   "11_secrets_medium.txt",
        "low":      "12_secrets_low.txt",
    }
    for sev, report_file in sev_map.items():
        src = f"{output_dir}/js/secrets_{sev}.txt"
        if os.path.exists(src):
            with open(src) as s, open(f"{report_dir}/{report_file}", "w") as d:
                d.write(f"# SECRETS [{sev.upper()}] — {domain}\n\n")
                d.write(s.read())

    # ─────────────────────────────────────────────────────────────────────────
    # 13. 13_cve_findings.txt
    # ─────────────────────────────────────────────────────────────────────────
    with open(f"{report_dir}/13_cve_findings.txt", "w") as f:
        f.write(f"# CVE FINDINGS — {domain}\n")
        f.write(f"# Total: {len(all_cves)}\n\n")
        for cve in all_cves:
            f.write(f"[{cve.get('score',0):.1f}] {cve.get('id','')} — {cve.get('severity','')}\n")
            f.write(f"  Affects : {cve.get('affects','')}\n")
            f.write(f"  Desc    : {cve.get('description','')[:200]}\n")
            if cve.get("found_on"):
                f.write(f"  Found on: {', '.join(cve['found_on'][:3])}\n")
            f.write("\n")

    # ─────────────────────────────────────────────────────────────────────────
    # 14. 14_nuclei_findings.txt
    # ─────────────────────────────────────────────────────────────────────────
    with open(f"{report_dir}/14_nuclei_findings.txt", "w") as f:
        f.write(f"# NUCLEI FINDINGS — {domain}\n")
        f.write(f"# Total: {len(nuclei)}\n\n")
        for item in nuclei:
            info    = item.get("info", {})
            sev     = info.get("severity", "info").upper()
            name    = info.get("name", "")
            matched = item.get("matched-at", "")
            tmpl    = item.get("template-id", "")
            f.write(f"[{sev}] {name}\n")
            f.write(f"  Template : {tmpl}\n")
            f.write(f"  Matched  : {matched}\n\n")

    log.success(f"All reports saved → {report_dir}/")
    return report_dir


def print_terminal_summary(domain: str, stats: dict, report_dir: str):
    """Print a clean final summary to terminal."""
    print(f"\n{Colors.RED}{'═'*60}{Colors.RESET}")
    print(f"{Colors.RED}  RECON COMPLETE — {domain.upper()}{Colors.RESET}")
    print(f"{Colors.RED}{'═'*60}{Colors.RESET}\n")

    rows = [
        ("SUBDOMAINS FOUND",    stats.get("subdomains",       0), Colors.CYAN),
        ("LIVE HOSTS",          stats.get("live_hosts",        0), Colors.GREEN),
        ("OPEN PORTS",          stats.get("open_ports",        0), Colors.YELLOW),
        ("TOTAL ENDPOINTS",     stats.get("endpoints",         0), Colors.CYAN),
        ("JS FILES",            stats.get("js_files",          0), Colors.CYAN),
        ("PARAMETERS",          stats.get("parameters",        0), Colors.CYAN),
        ("API ENDPOINTS",       stats.get("api_endpoints",     0), Colors.CYAN),
        ("SECRETS CRITICAL",    stats.get("secrets_critical",  0), Colors.RED),
        ("SECRETS HIGH",        stats.get("secrets_high",      0), Colors.RED),
        ("SECRETS MEDIUM",      stats.get("secrets_medium",    0), Colors.YELLOW),
        ("CVEs FOUND",          stats.get("cves_total",        0), Colors.YELLOW),
        ("CVEs CRITICAL (9+)",  stats.get("cves_critical",     0), Colors.RED),
        ("NUCLEI FINDINGS",     stats.get("nuclei_findings",   0), Colors.MAGENTA),
    ]

    for label, value, color in rows:
        bar = color if value > 0 else Colors.MUTED if hasattr(Colors, 'MUTED') else Colors.RESET
        print(f"  {bar}{label:<28}{Colors.RESET}  {Colors.WHITE}{value}{Colors.RESET}")

    print(f"\n{Colors.GREEN}  REPORTS → {report_dir}/{Colors.RESET}")
    print(f"{Colors.RED}{'═'*60}{Colors.RESET}\n")
