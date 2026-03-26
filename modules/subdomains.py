"""
subdomains.py — Phase 1
Runs every tool ONE BY ONE. Saves progress after each tool.
Final output: one clean deduplicated subdomains.txt
"""

import requests
import re
import os
from modules.utils import Logger, save_txt, run_cmd


def _clean(output: str, domain: str) -> set:
    """Pull valid subdomains out of any tool output."""
    subs = set()
    for line in output.strip().split("\n"):
        line = re.sub(r'\x1b\[[0-9;]*m', '', line).strip().lower()
        for word in line.split():
            word = word.strip(".,;:\"'[](){}/")
            if (
                word.endswith("." + domain) or word == domain
                and "*" not in word
                and len(word) < 253
                and re.match(r'^[a-zA-Z0-9._-]+$', word)
            ):
                subs.add(word)
    return subs


def run_subfinder(domain, log):
    log.info("[1/9] subfinder starting...")
    _, out, err = run_cmd(["subfinder", "-d", domain, "-silent", "-all", "-recursive"], timeout=300)
    if err and "error" in err.lower():
        log.warn(f"subfinder error: {err[:150]}")
    result = _clean(out, domain)
    log.success(f"subfinder done → {len(result)} found")
    return result


def run_assetfinder(domain, log):
    log.info("[2/9] assetfinder starting...")
    _, out, _ = run_cmd(["assetfinder", "--subs-only", domain], timeout=120)
    result = _clean(out, domain)
    log.success(f"assetfinder done → {len(result)} found")
    return result


def run_findomain(domain, log):
    log.info("[3/9] findomain starting...")
    _, out, _ = run_cmd(["findomain", "--target", domain, "--quiet"], timeout=180)
    result = _clean(out, domain)
    log.success(f"findomain done → {len(result)} found")
    return result


def run_crtsh(domain, log):
    log.info("[4/9] crt.sh API querying...")
    subs = set()
    try:
        r = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=30, headers={"User-Agent": "Mozilla/5.0"}
        )
        for entry in r.json():
            for name in entry.get("name_value", "").split("\n"):
                name = name.replace("*.", "").strip().lower()
                if name.endswith(domain) and re.match(r'^[a-zA-Z0-9._-]+$', name):
                    subs.add(name)
        log.success(f"crt.sh done → {len(subs)} found")
    except Exception as e:
        log.warn(f"crt.sh failed: {e}")
    return subs


def run_wayback(domain, log):
    log.info("[5/9] Wayback Machine querying...")
    subs = set()
    try:
        r = requests.get(
            f"http://web.archive.org/cdx/search/cdx?url=*.{domain}"
            f"&output=json&fl=original&collapse=urlkey&limit=100000",
            timeout=60
        )
        pat = re.compile(r'([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+' + re.escape(domain))
        for entry in r.json()[1:]:
            for m in pat.findall(entry[0]):
                sub = (m[0] + domain).rstrip(".")
                if re.match(r'^[a-zA-Z0-9._-]+$', sub):
                    subs.add(sub.lower())
        log.success(f"wayback done → {len(subs)} found")
    except Exception as e:
        log.warn(f"wayback failed: {e}")
    return subs


def run_github_subdomains(domain, token, log):
    log.info("[6/9] github-subdomains...")
    if not token:
        log.warn("No GitHub token in config.yaml — skipping")
        return set()
    _, out, _ = run_cmd(
        ["github-subdomains", "-d", domain, "-t", token, "-silent"],
        timeout=180
    )
    result = _clean(out, domain)
    log.success(f"github-subdomains done → {len(result)} found")
    return result


def run_dnsx_brute(domain, wordlist, log):
    log.info("[7/9] dnsx brute force...")
    if not os.path.exists(wordlist):
        log.warn(f"Wordlist not found: {wordlist} — skipping dnsx brute")
        return set()
    candidates = f"/tmp/candidates_{domain}.txt"
    with open(wordlist) as wl, open(candidates, "w") as out:
        for w in wl:
            w = w.strip()
            if w:
                out.write(f"{w}.{domain}\n")
    _, out, _ = run_cmd(
        ["dnsx", "-l", candidates, "-silent", "-a", "-resp"],
        timeout=600
    )
    subs = set()
    for line in out.strip().split("\n"):
        line = line.strip().lower()
        parts = line.split()
        if parts:
            sub = parts[0].strip("[]")
            if sub.endswith(domain) and re.match(r'^[a-zA-Z0-9._-]+$', sub):
                subs.add(sub)
    try:
        os.remove(candidates)
    except:
        pass
    log.success(f"dnsx-brute done → {len(subs)} found")
    return subs


def run_puredns(domain, wordlist, resolvers, log):
    log.info("[8/9] puredns brute force...")
    if not os.path.exists(wordlist):
        log.warn("Wordlist not found — skipping puredns")
        return set()
    if not os.path.exists(resolvers):
        log.warn("Resolvers not found — skipping puredns")
        return set()
    _, out, _ = run_cmd(
        ["puredns", "brute", wordlist, domain, "--resolvers", resolvers, "-q"],
        timeout=900
    )
    result = _clean(out, domain)
    log.success(f"puredns done → {len(result)} found")
    return result


def run_amass(domain, log):
    log.info("[9/9] amass starting (slowest — up to 15 mins)...")
    _, out, _ = run_cmd(
        ["amass", "enum", "-passive", "-d", domain],
        timeout=900
    )
    result = _clean(out, domain)
    log.success(f"amass done → {len(result)} found")
    return result


# ─── Main ─────────────────────────────────────────────────────────────────────

def enumerate_all_subdomains(domain, config, output_dir, log):
    log.phase(1, "SUBDOMAIN ENUMERATION — ONE BY ONE")

    master   = set()
    token    = config.get("apis", {}).get("github", "")
    wordlist = config.get("wordlists", {}).get("subdomains", "")
    resolvers = config.get("tools", {}).get("resolvers", "/tmp/resolvers.txt")

    steps = [
        ("subfinder",         lambda: run_subfinder(domain, log)),
        ("assetfinder",       lambda: run_assetfinder(domain, log)),
        ("findomain",         lambda: run_findomain(domain, log)),
        ("crt.sh",            lambda: run_crtsh(domain, log)),
        ("wayback",           lambda: run_wayback(domain, log)),
        ("github-subdomains", lambda: run_github_subdomains(domain, token, log)),
        ("dnsx-brute",        lambda: run_dnsx_brute(domain, wordlist, log)),
        ("puredns",           lambda: run_puredns(domain, wordlist, resolvers, log)),
        ("amass",             lambda: run_amass(domain, log)),
    ]

    for name, func in steps:
        try:
            before = len(master)
            found  = func()
            master.update(found)
            new    = len(master) - before
            print(f"  → {name}: +{new} new | total so far: {len(master)}")
            # Save after every tool — never lose progress
            save_txt(f"{output_dir}/subdomains.txt", master)
        except Exception as e:
            log.warn(f"{name} crashed: {e}")
        print()

    # Always add the base domain
    master.add(domain)

    # Final clean
    final = set()
    for s in master:
        s = s.strip().lower()
        if s and domain in s and "*" not in s and re.match(r'^[a-zA-Z0-9._-]+$', s):
            final.add(s)

    save_txt(f"{output_dir}/subdomains.txt", final)
    log.success(f"TOTAL UNIQUE SUBDOMAINS: {len(final)}")
    return sorted(final)
