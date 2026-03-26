#!/usr/bin/env python3
"""
recon.py — ReconPipeline v2.0
Full recon: subdomains → live hosts → ports → endpoints → secrets → CVEs → report
Usage: python3 recon.py -d target.com
"""

import argparse
import sys
import os
import json
from datetime import datetime

from modules.utils        import Logger, load_config, setup_output_dir, print_banner, save_json, Colors
from modules.subdomains   import enumerate_all_subdomains
from modules.probing      import probe_live_hosts
from modules.portscan     import scan_ports
from modules.endpoints    import discover_endpoints
from modules.jsanalysis   import analyze_all_secrets
from modules.cve_matching import match_cves
from modules.report       import generate_report, print_terminal_summary


def parse_args():
    p = argparse.ArgumentParser(
        description="ReconPipeline v2.0 — automated recon for bug bounty",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  python3 recon.py -d example.com
  python3 recon.py -d example.com --skip-ports
  python3 recon.py -d example.com --only-subdomains
  python3 recon.py -d example.com --resume
        """
    )
    p.add_argument("-d", "--domain",          required=True, help="Target domain")
    p.add_argument("-o", "--output",          default="results")
    p.add_argument("-c", "--config",          default="config.yaml")
    p.add_argument("--skip-subdomains",       action="store_true")
    p.add_argument("--skip-probing",          action="store_true")
    p.add_argument("--skip-ports",            action="store_true")
    p.add_argument("--skip-endpoints",        action="store_true")
    p.add_argument("--skip-secrets",          action="store_true")
    p.add_argument("--skip-cve",              action="store_true")
    p.add_argument("--only-subdomains",       action="store_true")
    p.add_argument("--resume",                action="store_true")
    p.add_argument("--resume-dir",            default=None)
    return p.parse_args()


def find_latest_output(domain, base):
    if not os.path.exists(base):
        return None
    matches = sorted(
        [d for d in os.listdir(base)
         if d.startswith(domain) and os.path.isdir(os.path.join(base, d))],
        reverse=True
    )
    return os.path.join(base, matches[0]) if matches else None


def main():
    args   = parse_args()
    domain = args.domain.strip().lower()
    domain = domain.replace("https://","").replace("http://","").rstrip("/")

    config = load_config(args.config)

    # Setup output directory
    if args.resume:
        output_dir = args.resume_dir or find_latest_output(domain, args.output)
        if not output_dir or not os.path.exists(output_dir):
            output_dir = setup_output_dir(domain, args.output)
    else:
        output_dir = setup_output_dir(domain, args.output)

    log = Logger(output_dir)
    print_banner(domain, output_dir)

    stats = {
        "subdomains":      0,
        "live_hosts":      0,
        "open_ports":      0,
        "endpoints":       0,
        "js_files":        0,
        "parameters":      0,
        "api_endpoints":   0,
        "secrets_critical":0,
        "secrets_high":    0,
        "secrets_medium":  0,
        "cves_total":      0,
        "cves_critical":   0,
        "nuclei_findings": 0,
    }

    start = datetime.now()

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 1: SUBDOMAINS
    # ─────────────────────────────────────────────────────────────────────────
    subs_file = f"{output_dir}/subdomains.txt"
    live_file = f"{output_dir}/live_hosts.json"

    if not args.skip_subdomains:
        resume_exists = args.resume and os.path.exists(subs_file)
        if resume_exists:
            log.info("Resuming — loading existing subdomains.txt")
            with open(subs_file) as f:
                subdomains = [l.strip() for l in f if l.strip()]
        else:
            subdomains = enumerate_all_subdomains(domain, config, output_dir, log)
        stats["subdomains"] = len(subdomains)
    else:
        if os.path.exists(subs_file):
            with open(subs_file) as f:
                subdomains = [l.strip() for l in f if l.strip()]
        else:
            subdomains = [domain]
            with open(subs_file, "w") as f:
                f.write(domain + "\n")

    if not subdomains:
        log.warn("No subdomains found — using base domain")
        subdomains = [domain]
        with open(subs_file, "w") as f:
            f.write(domain + "\n")

    if args.only_subdomains:
        print_terminal_summary(domain, stats, output_dir)
        return

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 2: LIVE HOSTS
    # ─────────────────────────────────────────────────────────────────────────
    if not args.skip_probing:
        resume_exists = args.resume and os.path.exists(live_file)
        if resume_exists:
            log.info("Resuming — loading existing live_hosts.json")
            with open(live_file) as f:
                live_hosts = json.load(f)
        else:
            live_hosts = probe_live_hosts(subs_file, output_dir, config, log)
        stats["live_hosts"] = len(live_hosts)
    else:
        if os.path.exists(live_file):
            with open(live_file) as f:
                live_hosts = json.load(f)
        else:
            live_hosts = []

    if not live_hosts:
        log.warn("No live hosts found — port scan will use subdomains directly")

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 3: PORT SCANNING
    # ─────────────────────────────────────────────────────────────────────────
    if not args.skip_ports:
        port_results = scan_ports(live_file, subs_file, output_dir, config, log)
        total_ports  = sum(len(d.get("services",[])) for d in port_results.values())
        stats["open_ports"] = total_ports

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 4: ENDPOINTS
    # ─────────────────────────────────────────────────────────────────────────
    if not args.skip_endpoints:
        buckets = discover_endpoints(live_hosts, domain, output_dir, config, log)
        stats["endpoints"]     = len(buckets.get("all_urls", []))
        stats["js_files"]      = len(buckets.get("js_files", []))
        stats["parameters"]    = len(buckets.get("parameters", []))
        stats["api_endpoints"] = len(buckets.get("api_endpoints", []))

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 5: SECRETS
    # ─────────────────────────────────────────────────────────────────────────
    if not args.skip_secrets:
        js_path = f"{output_dir}/js_files.txt"
        if os.path.exists(js_path):
            secret_results = analyze_all_secrets(output_dir, config, log)
            counts = secret_results.get("counts", {})
            stats["secrets_critical"] = counts.get("CRITICAL", 0)
            stats["secrets_high"]     = counts.get("HIGH",     0)
            stats["secrets_medium"]   = counts.get("MEDIUM",   0)
        else:
            log.warn("js_files.txt not found — run endpoint discovery first")

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 6: CVE MATCHING
    # ─────────────────────────────────────────────────────────────────────────
    if not args.skip_cve and live_hosts:
        cve_results = match_cves(live_hosts, output_dir, config, log)
        all_cves    = cve_results.get("cves", [])
        nuclei_list = cve_results.get("nuclei_findings", [])
        stats["cves_total"]      = len(all_cves)
        stats["cves_critical"]   = len([c for c in all_cves if c.get("score",0) >= 9.0])
        stats["nuclei_findings"] = len(nuclei_list)

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 7: REPORT
    # ─────────────────────────────────────────────────────────────────────────
    report_dir = generate_report(domain, output_dir, stats, log)

    # Save run metadata
    elapsed = datetime.now() - start
    save_json(f"{output_dir}/run_info.json", {
        "domain":  domain,
        "started": start.isoformat(),
        "elapsed": f"{int(elapsed.total_seconds()//60)}m {int(elapsed.total_seconds()%60)}s",
        "stats":   stats,
    })

    print_terminal_summary(domain, stats, report_dir)
    log.info(f"Elapsed: {int(elapsed.total_seconds()//60)}m {int(elapsed.total_seconds()%60)}s")


if __name__ == "__main__":
    main()
