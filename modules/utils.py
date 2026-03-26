"""
utils.py — Shared utilities for ReconPipeline
"""

import os, sys, subprocess, json, yaml
from datetime import datetime

# ─── FIX: Inject Go binary paths so subprocess always finds tools ─────────────
GO_PATHS = [
    "/root/go/bin",
    "/home/kali/go/bin",
    os.path.expanduser("~/go/bin"),
    "/usr/local/go/bin",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/snap/bin",
]

def get_env() -> dict:
    env  = os.environ.copy()
    curr = env.get("PATH", "")
    ext  = ":".join(p for p in GO_PATHS if os.path.isdir(p) and p not in curr)
    env["PATH"] = (ext + ":" + curr) if ext else curr
    return env

def find_tool(name: str) -> str:
    """Return full path to a binary, searching all known locations."""
    for d in get_env()["PATH"].split(":"):
        fp = os.path.join(d, name)
        if os.path.isfile(fp) and os.access(fp, os.X_OK):
            return fp
    return name

def run_cmd(cmd: list, timeout: int = 300, input_data: str = None):
    """Run a command with full PATH. Returns (returncode, stdout, stderr)."""
    if cmd:
        cmd[0] = find_tool(cmd[0])
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout, input=input_data, env=get_env()
        )
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"Timeout: {cmd[0]}"
    except FileNotFoundError:
        return -1, "", f"Not found: {cmd[0]} — run bash install.sh"
    except Exception as e:
        return -1, "", str(e)


# ─── Colors ───────────────────────────────────────────────────────────────────
class Colors:
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
    CYAN='\033[0;36m'; MAGENTA='\033[0;35m'; WHITE='\033[1;37m'
    BOLD='\033[1m'; RESET='\033[0m'


# ─── Logger ───────────────────────────────────────────────────────────────────
class Logger:
    def __init__(self, output_dir=None):
        self.log_file = os.path.join(output_dir, "recon.log") if output_dir else None

    def _w(self, msg):
        if self.log_file:
            with open(self.log_file, "a") as f:
                f.write(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}\n")

    def info(self, m):    print(f"{Colors.CYAN}[*] {m}{Colors.RESET}");         self._w(f"[*] {m}")
    def success(self, m): print(f"{Colors.GREEN}[+] {m}{Colors.RESET}");        self._w(f"[+] {m}")
    def warn(self, m):    print(f"{Colors.YELLOW}[!] {m}{Colors.RESET}");       self._w(f"[!] {m}")
    def error(self, m):   print(f"{Colors.RED}[-] {m}{Colors.RESET}");          self._w(f"[-] {m}")
    def critical(self, m):print(f"{Colors.RED}{Colors.BOLD}[!!!] {m}{Colors.RESET}"); self._w(f"[!!!] {m}")
    def stat(self, label, value, color=None):
        c = color or Colors.GREEN
        print(f"  {c}{label:<30}{Colors.RESET} {Colors.WHITE}{value}{Colors.RESET}")
        self._w(f"  {label}: {value}")
    def phase(self, n, name):
        line = f"\n{'='*55}\n  PHASE {n}: {name}\n{'='*55}"
        print(f"{Colors.MAGENTA}{line}{Colors.RESET}"); self._w(line)


# ─── Config ───────────────────────────────────────────────────────────────────
def load_config(path="config.yaml") -> dict:
    if not os.path.exists(path):
        print(f"[-] Config not found: {path}"); sys.exit(1)
    with open(path) as f:
        return yaml.safe_load(f)


# ─── Output dir ───────────────────────────────────────────────────────────────
def setup_output_dir(domain: str, base_dir="results") -> str:
    ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.join(base_dir, f"{domain}_{ts}")
    for sub in ["", "ports", "endpoints", "js", "cves"]:
        os.makedirs(os.path.join(out, sub) if sub else out, exist_ok=True)
    return out


# ─── File helpers ─────────────────────────────────────────────────────────────
def save_txt(filepath: str, data):
    d = os.path.dirname(filepath)
    if d: os.makedirs(d, exist_ok=True)
    with open(filepath, "w") as f:
        f.write("\n".join(sorted(str(x) for x in data if x)))

def save_json(filepath: str, data):
    d = os.path.dirname(filepath)
    if d: os.makedirs(d, exist_ok=True)
    with open(filepath, "w") as f:
        json.dump(data, f, indent=2, default=str)

def load_txt(filepath: str) -> list:
    if not os.path.exists(filepath): return []
    with open(filepath) as f:
        return [l.strip() for l in f if l.strip()]

def load_json(filepath: str):
    if not os.path.exists(filepath): return {}
    try:
        with open(filepath) as f: return json.load(f)
    except: return {}


# ─── Tool checker ─────────────────────────────────────────────────────────────
def check_all_tools(log: Logger):
    tools = ["subfinder","httpx","naabu","nmap","katana","gau",
             "waybackurls","assetfinder","hakrawler","gospider","nuclei","dnsx"]
    log.info("Checking tools:")
    missing = []
    for t in tools:
        r = subprocess.run(["which", t], capture_output=True, text=True, env=get_env())
        if r.returncode == 0:
            log.success(f"  {t:<20} {r.stdout.strip()}")
        else:
            log.warn(f"  {t:<20} NOT FOUND")
            missing.append(t)
    if missing:
        log.warn(f"Missing: {', '.join(missing)} — run: bash install.sh")
    return missing


# ─── Banner / Summary ─────────────────────────────────────────────────────────
def print_banner(domain: str, output_dir: str):
    print(f"\n{Colors.RED}")
    print("  ██████╗ ███████╗ ██████╗ ██████╗ ███╗  ██╗")
    print("  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗ ██║")
    print("  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗██║")
    print("  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚████║")
    print("  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚███║")
    print(f"  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚══╝{Colors.RESET}")
    print(f"\n  TARGET : {Colors.CYAN}{domain}{Colors.RESET}")
    print(f"  OUTPUT : {Colors.CYAN}{output_dir}{Colors.RESET}")
    print(f"  TIME   : {Colors.CYAN}{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.RESET}")
    print(f"{Colors.RED}{'='*55}{Colors.RESET}\n")

def print_summary(stats: dict, output_dir: str):
    print(f"\n{Colors.GREEN}{'='*55}\n  RECON COMPLETE\n{'='*55}{Colors.RESET}")
    for k, v in stats.items():
        c = Colors.RED if "critical" in k and v > 0 else Colors.GREEN
        print(f"  {c}{k.replace('_',' ').upper():<30}{Colors.RESET} {v}")
    print(f"\n  Results saved in: {Colors.CYAN}{output_dir}/{Colors.RESET}")
    print(f"{Colors.GREEN}{'='*55}{Colors.RESET}\n")
