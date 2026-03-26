"""
portscan.py — Phase 3: Port Scanning
Goes through hosts ONE BY ONE.
naabu fast sweep first, then nmap deep scan per host.
Falls back to all subdomains if live hosts list is empty.
"""

import json
import re
import os
import xml.etree.ElementTree as ET
from modules.utils import Logger, run_cmd, save_json, load_json


def naabu_scan_host(host: str, top_ports: int, log: Logger) -> list:
    """Fast port discovery on a single host."""
    _, stdout, stderr = run_cmd([
        "naabu",
        "-host",  host,
        "-top-ports", str(top_ports),
        "-silent",
        "-json"
    ], timeout=120)

    ports = []
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            port  = entry.get("port")
            if port:
                ports.append(int(port))
        except:
            # fallback: "host:port" format
            if ":" in line:
                try:
                    ports.append(int(line.strip().split(":")[-1]))
                except:
                    pass
    return ports


def nmap_deep_scan(host: str, ports: list, log: Logger) -> dict:
    """Full nmap scan on confirmed open ports."""
    if not ports:
        return {"host": host, "ports": [], "services": [], "vulns": []}

    port_str = ",".join(str(p) for p in sorted(ports))

    _, stdout, _ = run_cmd([
        "nmap",
        "-sV",                    # service version
        "-sC",                    # default scripts
        "--script", ",".join([
            "http-title",
            "http-headers",
            "http-methods",
            "http-auth-finder",
            "http-robots.txt",
            "ssl-cert",
            "ssl-enum-ciphers",
            "ssl-heartbleed",
            "ftp-anon",
            "smb-vuln-ms17-010",
            "smb-security-mode",
            "banner",
            "http-shellshock",
            "http-open-redirect",
            "http-internal-ip-disclosure",
            "http-default-accounts",
        ]),
        "-p",    port_str,
        "--open",
        "-T4",
        "-oX",   "-",            # XML to stdout
        host
    ], timeout=300)

    services  = parse_nmap_xml(stdout)
    vulns     = extract_vulns(stdout)

    return {
        "host":     host,
        "ports":    ports,
        "services": services,
        "vulns":    vulns,
    }


def parse_nmap_xml(xml: str) -> list:
    services = []
    if not xml.strip():
        return services
    try:
        root = ET.fromstring(xml)
        for host_el in root.findall("host"):
            ports_el = host_el.find("ports")
            if not ports_el:
                continue
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if not state_el or state_el.get("state") != "open":
                    continue
                svc_el = port_el.find("service")
                entry  = {
                    "port":     int(port_el.get("portid", 0)),
                    "protocol": port_el.get("protocol", "tcp"),
                    "service":  "",
                    "product":  "",
                    "version":  "",
                    "scripts":  {},
                }
                if svc_el is not None:
                    entry["service"]  = svc_el.get("name", "")
                    entry["product"]  = svc_el.get("product", "")
                    entry["version"]  = svc_el.get("version", "")
                for script_el in port_el.findall("script"):
                    sid = script_el.get("id", "")
                    sout = script_el.get("output", "")
                    if sout:
                        entry["scripts"][sid] = sout[:300]
                services.append(entry)
    except ET.ParseError:
        # Fallback regex parse
        for m in re.finditer(r'(\d+)/(\w+)\s+open\s+(\S+)\s*(.*)', xml):
            services.append({
                "port":    int(m.group(1)),
                "protocol": m.group(2),
                "service":  m.group(3),
                "product":  m.group(4).strip(),
                "version":  "",
                "scripts":  {},
            })
    return services


def extract_vulns(nmap_output: str) -> list:
    """Pull vulnerability findings from nmap script output."""
    vulns = []
    patterns = [
        (r"VULNERABLE",               "HIGH"),
        (r"CVE-\d{4}-\d+",            "HIGH"),
        (r"heartbleed",               "CRITICAL"),
        (r"EternalBlue|MS17-010",     "CRITICAL"),
        (r"shellshock",               "CRITICAL"),
        (r"Anonymous FTP login",      "MEDIUM"),
        (r"open redirect",            "MEDIUM"),
        (r"SQL injection",            "HIGH"),
    ]
    for pattern, sev in patterns:
        if re.search(pattern, nmap_output, re.IGNORECASE):
            vulns.append({"pattern": pattern, "severity": sev})
    return vulns


def scan_ports(live_hosts_file: str, subdomains_file: str,
               output_dir: str, config: dict, log: Logger) -> dict:
    log.phase(3, "PORT SCANNING — ONE HOST AT A TIME")

    top_ports = config.get("ports", {}).get("naabu_top", 3000)
    ports_dir = f"{output_dir}/ports"
    os.makedirs(ports_dir, exist_ok=True)

    # ── Get host list — prefer live hosts, fallback to all subdomains ─────────
    hosts = []

    if os.path.exists(live_hosts_file):
        live = load_json(live_hosts_file)
        if isinstance(live, list):
            for h in live:
                url = h.get("url", "")
                sub = url.replace("https://","").replace("http://","").split("/")[0]
                if sub:
                    hosts.append(sub)

    if not hosts:
        log.warn("Live hosts empty — falling back to all subdomains for port scan")
        if os.path.exists(subdomains_file):
            with open(subdomains_file) as f:
                hosts = [l.strip() for l in f if l.strip()]

    hosts = list(set(hosts))
    log.info(f"Scanning {len(hosts)} hosts for open ports...")

    all_results   = {}
    all_port_lines = []
    total_ports   = 0
    total_vulns   = 0

    for i, host in enumerate(hosts, 1):
        log.info(f"[{i}/{len(hosts)}] Scanning {host}...")

        # Step 1: naabu fast discovery
        open_ports = naabu_scan_host(host, top_ports, log)

        if not open_ports:
            log.warn(f"  naabu found no ports on {host}")
            # Try common ports directly with nmap as fallback
            open_ports = [80, 443, 8080, 8443, 22, 21, 25, 3306, 5432, 8000, 9000]
            log.info(f"  Trying common ports directly on {host}...")

        log.info(f"  naabu: {open_ports}")

        # Step 2: nmap deep scan
        result = nmap_deep_scan(host, open_ports, log)
        all_results[host] = result

        svc_count  = len(result["services"])
        vuln_count = len(result["vulns"])
        total_ports += svc_count
        total_vulns += vuln_count

        log.success(f"  {host} → {svc_count} services, {vuln_count} vulns")

        # Alert on vulns immediately
        for v in result["vulns"]:
            log.critical(f"  [{v['severity']}] {host} — {v['pattern']}")

        # Build port lines
        for svc in result["services"]:
            line = f"{host}:{svc['port']} {svc['protocol']} {svc['service']} {svc['product']} {svc['version']}".strip()
            all_port_lines.append(line)

        # Save progress after every host
        save_json(f"{ports_dir}/port_scan_full.json", all_results)

    # ── Save final outputs ────────────────────────────────────────────────────
    with open(f"{output_dir}/open_ports.txt", "w") as f:
        f.write("\n".join(all_port_lines))

    # Vuln summary
    all_vulns = []
    for host, data in all_results.items():
        for v in data.get("vulns", []):
            v["host"] = host
            all_vulns.append(v)
    save_json(f"{ports_dir}/nmap_vulns.json", all_vulns)

    log.stat("Hosts scanned",    len(all_results))
    log.stat("Total open ports", total_ports)
    log.stat("Vulnerabilities",  total_vulns)

    return all_results
