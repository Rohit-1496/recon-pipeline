#!/bin/bash

# ============================================================
#  ReconPipeline - Auto Installer
#  Installs ALL required tools in one shot
# ============================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

PASS="${GREEN}[✓]${NC}"
FAIL="${RED}[✗]${NC}"
INFO="${CYAN}[*]${NC}"
WARN="${YELLOW}[!]${NC}"

echo -e "${CYAN}"
echo "  ██████╗ ███████╗ ██████╗ ██████╗ ███╗  ██╗"
echo "  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗ ██║"
echo "  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗██║"
echo "  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚████║"
echo "  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚███║"
echo "  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚══╝"
echo "       RECON PIPELINE - INSTALLER v1.0"
echo -e "${NC}"

# ─── Check root ───────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    echo -e "${WARN} Not running as root. Some installs may fail."
    echo -e "${INFO} Re-run with: sudo bash install.sh"
fi

# ─── Detect OS ────────────────────────────────────────────
OS=$(uname -s)
ARCH=$(uname -m)
echo -e "${INFO} Detected OS: ${OS} | Arch: ${ARCH}"

# ─── Install Go ───────────────────────────────────────────
install_go() {
    if command -v go &>/dev/null; then
        echo -e "${PASS} Go already installed: $(go version)"
        return
    fi
    echo -e "${INFO} Installing Go..."
    GO_VERSION="1.22.0"
    if [ "$ARCH" == "x86_64" ]; then
        GO_ARCH="amd64"
    else
        GO_ARCH="arm64"
    fi
    wget -q "https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz" -O /tmp/go.tar.gz
    rm -rf /usr/local/go
    tar -C /usr/local -xzf /tmp/go.tar.gz
    echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
    export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
    echo -e "${PASS} Go installed: $(go version)"
}

# ─── Install Python deps ──────────────────────────────────
install_python_deps() {
    echo -e "\n${INFO} Installing Python dependencies..."
    pip3 install -q requests pyyaml colorama jinja2 tldextract python-nmap 2>/dev/null
    npm install -g js-beautify 2>/dev/null && echo -e "${PASS} js-beautify installed" || echo -e "${WARN} js-beautify failed (optional)"
    echo -e "${PASS} Python deps installed"
}

# ─── Install Go tools ─────────────────────────────────────
install_go_tools() {
    echo -e "\n${INFO} Installing Go-based recon tools..."
    export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin

    GO_TOOLS=(
        "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        "github.com/projectdiscovery/httpx/cmd/httpx@latest"
        "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
        "github.com/projectdiscovery/katana/cmd/katana@latest"
        "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
        "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
        "github.com/projectdiscovery/chaos-client/cmd/chaos@latest"
        "github.com/lc/gau/v2/cmd/gau@latest"
        "github.com/tomnomnom/waybackurls@latest"
        "github.com/tomnomnom/assetfinder@latest"
        "github.com/tomnomnom/httprobe@latest"
        "github.com/hakluke/hakrawler@latest"
        "github.com/jaeles-project/gospider@latest"
        "github.com/gwen001/github-subdomains@latest"
        "github.com/Findomain/Findomain@latest"
        "github.com/bp0lr/gauplus@latest"
    )

    for tool in "${GO_TOOLS[@]}"; do
        TOOL_NAME=$(basename "$tool" | sed 's/@latest//')
        echo -ne "  Installing ${TOOL_NAME}..."
        if go install "$tool" &>/dev/null; then
            echo -e " ${PASS}"
        else
            echo -e " ${FAIL} (check manually)"
        fi
    done
}

# ─── Install apt tools ────────────────────────────────────
install_apt_tools() {
    echo -e "\n${INFO} Installing system tools..."
    apt-get update -qq 2>/dev/null

    APT_TOOLS=("nmap" "masscan" "curl" "wget" "git" "jq" "nodejs" "npm")

    for tool in "${APT_TOOLS[@]}"; do
        echo -ne "  Installing ${tool}..."
        if apt-get install -y -qq "$tool" &>/dev/null; then
            echo -e " ${PASS}"
        else
            echo -e " ${FAIL}"
        fi
    done
}

# ─── Install SecretFinder ─────────────────────────────────
install_secretfinder() {
    echo -e "\n${INFO} Installing SecretFinder..."
    if [ ! -d "/opt/SecretFinder" ]; then
        git clone -q https://github.com/m4ll0k/SecretFinder.git /opt/SecretFinder
        pip3 install -q -r /opt/SecretFinder/requirements.txt 2>/dev/null
        echo -e "${PASS} SecretFinder installed at /opt/SecretFinder"
    else
        echo -e "${PASS} SecretFinder already exists"
    fi
}

# ─── Install LinkFinder ───────────────────────────────────
install_linkfinder() {
    echo -e "\n${INFO} Installing LinkFinder..."
    if [ ! -d "/opt/LinkFinder" ]; then
        git clone -q https://github.com/GerbenJavado/LinkFinder.git /opt/LinkFinder
        pip3 install -q -r /opt/LinkFinder/requirements.txt 2>/dev/null
        echo -e "${PASS} LinkFinder installed at /opt/LinkFinder"
    else
        echo -e "${PASS} LinkFinder already exists"
    fi
}

# ─── Install JSluice ──────────────────────────────────────
install_jsluice() {
    echo -e "\n${INFO} Installing jsluice..."
    export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
    if go install github.com/BishopFox/jsluice/cmd/jsluice@latest &>/dev/null; then
        echo -e "${PASS} jsluice installed"
    else
        echo -e "${WARN} jsluice failed (optional)"
    fi
}

# ─── Install puredns ──────────────────────────────────────
install_puredns() {
    echo -e "\n${INFO} Installing puredns..."
    export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
    if go install github.com/d3mondev/puredns/v2@latest &>/dev/null; then
        echo -e "${PASS} puredns installed"
        # Download public resolvers
        wget -q https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt \
            -O /tmp/resolvers.txt
        echo -e "${PASS} Resolvers downloaded to /tmp/resolvers.txt"
    else
        echo -e "${WARN} puredns failed (optional)"
    fi
}

# ─── Install amass ────────────────────────────────────────
install_amass() {
    echo -e "\n${INFO} Installing amass..."
    export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
    if go install github.com/owasp-amass/amass/v4/...@master &>/dev/null; then
        echo -e "${PASS} amass installed"
    else
        echo -e "${WARN} amass failed - try: snap install amass"
    fi
}

# ─── Install paramspider ──────────────────────────────────
install_paramspider() {
    echo -e "\n${INFO} Installing ParamSpider..."
    if [ ! -d "/opt/ParamSpider" ]; then
        git clone -q https://github.com/devanshbatham/ParamSpider.git /opt/ParamSpider
        pip3 install -q -r /opt/ParamSpider/requirements.txt 2>/dev/null
        echo -e "${PASS} ParamSpider installed at /opt/ParamSpider"
    else
        echo -e "${PASS} ParamSpider already exists"
    fi
}

# ─── Update nuclei templates ──────────────────────────────
update_nuclei_templates() {
    echo -e "\n${INFO} Updating Nuclei templates..."
    export PATH=$PATH:$HOME/go/bin
    nuclei -update-templates -silent 2>/dev/null
    echo -e "${PASS} Nuclei templates updated"
}

# ─── Download SecLists wordlists ──────────────────────────
install_wordlists() {
    echo -e "\n${INFO} Checking SecLists..."
    if [ ! -d "/usr/share/seclists" ]; then
        echo -e "${INFO} Downloading SecLists (this takes a few minutes)..."
        git clone -q --depth=1 https://github.com/danielmiessler/SecLists.git \
            /usr/share/seclists
        echo -e "${PASS} SecLists installed at /usr/share/seclists"
    else
        echo -e "${PASS} SecLists already installed"
    fi
}

# ─── Verify all tools ─────────────────────────────────────
verify_tools() {
    echo -e "\n${INFO} Verifying installations..."
    echo ""

    TOOLS=("subfinder" "httpx" "naabu" "katana" "nuclei" "dnsx"
           "gau" "waybackurls" "assetfinder" "hakrawler"
           "gospider" "nmap" "masscan")

    ALL_GOOD=true
    for tool in "${TOOLS[@]}"; do
        if command -v "$tool" &>/dev/null; then
            echo -e "  ${PASS} $tool"
        else
            echo -e "  ${FAIL} $tool — NOT FOUND"
            ALL_GOOD=false
        fi
    done

    # Check Python scripts
    for script in "/opt/SecretFinder/SecretFinder.py" "/opt/LinkFinder/linkfinder.py"; do
        if [ -f "$script" ]; then
            echo -e "  ${PASS} $script"
        else
            echo -e "  ${FAIL} $script — NOT FOUND"
        fi
    done

    echo ""
    if $ALL_GOOD; then
        echo -e "${GREEN}  All core tools installed successfully!${NC}"
    else
        echo -e "${WARN}  Some tools missing. Run install again or install manually."
    fi
}

# ─── Add Go to PATH permanently ───────────────────────────
setup_path() {
    GOPATH_LINE='export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin'
    if ! grep -q "go/bin" ~/.bashrc; then
        echo "$GOPATH_LINE" >> ~/.bashrc
    fi
    if ! grep -q "go/bin" ~/.zshrc 2>/dev/null; then
        echo "$GOPATH_LINE" >> ~/.zshrc 2>/dev/null || true
    fi
    export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
}

# ─── RUN ALL ──────────────────────────────────────────────
main() {
    install_go
    setup_path
    install_apt_tools
    install_python_deps
    install_go_tools
    install_amass
    install_puredns
    install_jsluice
    install_secretfinder
    install_linkfinder
    install_paramspider
    update_nuclei_templates
    install_wordlists
    verify_tools

    echo ""
    echo -e "${GREEN}════════════════════════════════════════${NC}"
    echo -e "${GREEN}  Installation Complete!${NC}"
    echo -e "${GREEN}  Run: source ~/.bashrc${NC}"
    echo -e "${GREEN}  Then: python3 recon.py -d example.com${NC}"
    echo -e "${GREEN}════════════════════════════════════════${NC}"
}

main
