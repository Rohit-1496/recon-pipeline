"""
cve_matching.py — Phase 6: CVE & Vulnerability Matching
Runs nuclei on every live subdomain ONE BY ONE.
Also queries NVD for detected tech stack CVEs.
"""

import re
import json
import os
import requests
from modules.utils import Logger, run_cmd, save_json, load_json

TECH_TAGS = {
    "wordpress":     ["wordpress","wp"],
    "drupal":        ["drupal"],
    "joomla":        ["joomla"],
    "laravel":       ["laravel"],
    "apache":        ["apache"],
    "nginx":         ["nginx"],
    "iis":           ["iis"],
    "tomcat":        ["apache-tomcat"],
    "jenkins":       ["jenkins"],
    "jboss":         ["jboss"],
    "weblogic":      ["weblogic"],
    "struts":        ["apache-struts"],
    "spring":        ["springboot","spring"],
    "jquery":        ["jquery"],
    "php":           ["php"],
    "grafana":       ["grafana"],
    "kibana":        ["kibana"],
    "elasticsearch": ["elasticsearch"],
    "gitlab":        ["gitlab"],
    "confluence":    ["confluence"],
    "jira":          ["jira"],
    "phpmyadmin":    ["phpmyadmin"],
    "adminer":       ["adminer"],
    "magento":       ["magento"],
}

ALWAYS_TAGS = ["exposure", "misconfig", "default-login", "panel", "takeover"]


def query_nvd(tech: str, version: str, log: Logger) -> list:
    cves = []
    try:
        r = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"keywordSearch": f"{tech} {version}".strip(), "resultsPerPage": 10},
            timeout=15,
            headers={"User-Agent": "ReconPipeline/1.0"}
        )
        if r.status_code != 200:
            return cves
        for vuln in r.json().get("vulnerabilities", []):
            cve   = vuln.get("cve", {})
            cid   = cve.get("id", "")
            mets  = cve.get("metrics", {})
            score = 0.0
            sev   = "UNKNOWN"
            if "cvssMetricV31" in mets:
                score = mets["cvssMetricV31"][0]["cvssData"]["baseScore"]
                sev   = mets["cvssMetricV31"][0]["cvssData"]["baseSeverity"]
            elif "cvssMetricV2" in mets:
                score = mets["cvssMetricV2"][0]["cvssData"]["baseScore"]
            descs = cve.get("descriptions", [])
            desc  = next((d["value"] for d in descs if d.get("lang") == "en"), "")
            cves.append({
                "id": cid, "score": score,
                "severity": sev, "description": desc[:250],
                "affects": f"{tech} {version}".strip()
            })
    except Exception as e:
        log.warn(f"NVD query failed for {tech}: {e}")
    return sorted(cves, key=lambda x: x["score"], reverse=True)


def run_nuclei_on_url(url: str, tags: str, output_file: str) -> list:
    """Run nuclei on a single URL."""
    _, stdout, _ = run_cmd([
        "nuclei",
        "-u",          url,
        "-tags",       tags,
        "-severity",   "critical,high,medium",
        "-c",          "20",
        "-timeout",    "10",
        "-rate-limit", "100",
        "-retries",    "1",
        "-json",
        "-silent",
    ], timeout=300)

    findings = []
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        try:
            findings.append(json.loads(line))
        except:
            pass

    # Append to output file
    if findings:
        with open(output_file, "a") as f:
            for item in findings:
                f.write(json.dumps(item) + "\n")

    return findings


def match_cves(live_hosts: list, output_dir: str,
               config: dict, log: Logger) -> dict:
    log.phase(6, "CVE & VULNERABILITY SCANNING — ONE URL AT A TIME")

    cves_dir = f"{output_dir}/cves"
    os.makedirs(cves_dir, exist_ok=True)
    nuclei_output = f"{cves_dir}/nuclei_output.jsonl"

    # ── Build tech inventory from live hosts ──────────────────────────────────
    tech_inventory = {}
    for host in live_hosts:
        for t in (host.get("tech", []) or []):
            t = str(t).strip()
            if not t:
                continue
            ver_match = re.search(r'([0-9]+\.[0-9]+(?:\.[0-9]+)?)', t)
            version   = ver_match.group(1) if ver_match else ""
            name      = re.sub(r'\s*[0-9][0-9.]*\s*$', '', t).strip()
            key       = f"{name} {version}".strip()
            if key not in tech_inventory:
                tech_inventory[key] = {"name": name, "version": version, "urls": [], "cves": []}
            tech_inventory[key]["urls"].append(host.get("url", ""))

    log.info(f"Technologies detected: {len(tech_inventory)}")

    # ── Query NVD for each tech ───────────────────────────────────────────────
    all_cves = []
    for key, data in tech_inventory.items():
        cves = query_nvd(data["name"], data["version"], log)
        for c in cves:
            c["found_on"] = data["urls"]
            all_cves.append(c)
            data["cves"].append(c["id"])
        if cves:
            top = cves[0]
            if top["score"] >= 7.0:
                log.critical(f"{key} → top CVE: {top['id']} (score {top['score']})")

    all_cves.sort(key=lambda x: x.get("score", 0), reverse=True)

    # ── Build nuclei tag set ──────────────────────────────────────────────────
    nuclei_tags = set(ALWAYS_TAGS)
    for key in tech_inventory:
        kl = key.lower()
        for keyword, tags in TECH_TAGS.items():
            if keyword in kl:
                nuclei_tags.update(tags)
    tags_str = ",".join(nuclei_tags)

    # ── Run nuclei on every live URL one by one ───────────────────────────────
    urls = [h.get("url", "") for h in live_hosts if h.get("url")]
    log.info(f"Running nuclei on {len(urls)} URLs with tags: {tags_str}")

    all_nuclei = []
    for i, url in enumerate(urls, 1):
        log.info(f"[{i}/{len(urls)}] nuclei → {url}")
        findings = run_nuclei_on_url(url, tags_str, nuclei_output)
        all_nuclei.extend(findings)
        if findings:
            for f in findings:
                sev  = f.get("info", {}).get("severity", "").upper()
                name = f.get("info", {}).get("name", "")
                if sev in ("CRITICAL", "HIGH"):
                    log.critical(f"  [{sev}] {name} → {url}")
                else:
                    log.success(f"  [{sev}] {name} → {url}")

    # ── Save results ──────────────────────────────────────────────────────────
    results = {
        "tech_inventory":  tech_inventory,
        "cves":            all_cves,
        "nuclei_findings": all_nuclei,
    }
    save_json(f"{cves_dir}/cve_matches.json", results)
    save_json(f"{output_dir}/cve_matches.json", results)

    # CVE text summary
    with open(f"{cves_dir}/cve_summary.txt", "w") as f:
        f.write("CVE FINDINGS — SORTED BY CVSS SCORE\n")
        f.write("=" * 60 + "\n\n")
        for cve in all_cves[:50]:
            f.write(f"[{cve['score']:.1f}] {cve['id']} — {cve['severity']}\n")
            f.write(f"  Affects : {cve['affects']}\n")
            f.write(f"  Desc    : {cve['description'][:200]}\n\n")

    crit_cves    = [c for c in all_cves    if c.get("score", 0) >= 9.0]
    crit_nuclei  = [f for f in all_nuclei
                    if f.get("info",{}).get("severity","").lower() in ("critical","high")]

    log.stat("Tech checked",        len(tech_inventory))
    log.stat("CVEs found",          len(all_cves))
    log.stat("CRITICAL CVEs (9+)",  len(crit_cves))
    log.stat("Nuclei findings",     len(all_nuclei))
    log.stat("Nuclei CRIT/HIGH",    len(crit_nuclei))

    return results
