#!/usr/bin/env bash
#
# install_linux.sh -- one-shot installer for bbtool on any Linux distro
# =======================================================================
#
# Run this from the root of a cloned bbtool repo (the directory that
# contains go.mod). It installs every dependency bbtool needs, sets up
# a local MariaDB instance (database created empty -- the schema itself
# is created automatically by bbtool's own Go code the first time it
# connects, nothing here runs a separate SQL file), builds the frontend
# and the server binary, then starts the server and prints the running
# URL.
#
# Package managers supported (auto-detected, you don't pick one):
#   apt (Debian/Ubuntu/Kali/Parrot/Mint), dnf (Fedora/RHEL 8+/Rocky/
#   AlmaLinux), yum (older RHEL/CentOS), pacman (Arch/Manjaro/
#   EndeavourOS), zypper (openSUSE), apk (Alpine).
#
# Usage:
#   chmod +x install_linux.sh
#   sudo ./install_linux.sh        (or just ./install_linux.sh if already root)
#
# Safe to re-run: anything already installed/configured is detected and
# skipped. A REQUIRED step (Go, Node, MariaDB, a browser) aborts the
# script with a clear error on failure. An OPTIONAL step (a recon tool
# bbtool degrades gracefully without) just warns and continues.
#
set -uo pipefail

# ---------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; CYAN='\033[0;36m'; NC='\033[0m'
log()    { echo -e "${GREEN}[+]${NC} $*"; }
warn()   { echo -e "${YELLOW}[!]${NC} $*"; }
fail()   { echo -e "${RED}[x]${NC} $*"; }
banner() { echo -e "${CYAN}$*${NC}"; }

MISSING_OPTIONAL=()
require_step() {
  local desc="$1"; shift
  log "$desc"
  if ! "$@"; then
    fail "REQUIRED step failed: $desc"
    fail "Fix the error above and re-run this script -- it is safe to run multiple times."
    exit 1
  fi
}
optional_step() {
  local desc="$1"; shift
  log "$desc"
  if ! "$@"; then
    warn "Optional step failed, continuing anyway: $desc"
    warn "bbtool runs fine without this -- it just skips the one feature that needs it."
    MISSING_OPTIONAL+=("$desc")
  fi
}

if [ "$(id -u)" -eq 0 ]; then
  as_root() { "$@"; }
else
  if ! command -v sudo >/dev/null 2>&1; then
    fail "Not running as root and 'sudo' isn't installed -- re-run as root (su -) or install sudo first."
    exit 1
  fi
  as_root() { sudo "$@"; }
fi

# ---------------------------------------------------------------------
# Must be run from the bbtool repo root
# ---------------------------------------------------------------------
if [ ! -f "go.mod" ] || ! grep -q '^module bbtool$' go.mod 2>/dev/null; then
  fail "This doesn't look like the bbtool repo root (no go.mod with 'module bbtool' here)."
  fail "cd into the directory containing go.mod first, then run: ./install_linux.sh"
  exit 1
fi
REPO_ROOT="$(pwd)"

echo ""
banner "=========================================================="
banner " bbtool Linux installer -- repo root: $REPO_ROOT"
banner "=========================================================="
echo ""

# Persist a PATH addition for future shells (one shared file) AND
# export it into the current shell immediately so the rest of THIS run
# can use it right away.
BBTOOL_PROFILE=/etc/profile.d/bbtool-env.sh
persist_path() {
  as_root mkdir -p /etc/profile.d
  if ! as_root grep -qF -- "$1" "$BBTOOL_PROFILE" 2>/dev/null; then
    echo "$1" | as_root tee -a "$BBTOOL_PROFILE" >/dev/null
    as_root chmod +x "$BBTOOL_PROFILE"
  fi
}

# Bash-native "is this TCP port accepting connections" check -- no
# curl/nc dependency needed so it works even on a bare-minimum image.
port_in_use() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
  local rc=$?
  exec 3<&- 2>/dev/null; exec 3>&- 2>/dev/null
  return $rc
}

# ---------------------------------------------------------------------
# Detect package manager + per-distro package name tables
# ---------------------------------------------------------------------
if   command -v apt-get >/dev/null 2>&1; then PKG_MGR=apt
elif command -v dnf     >/dev/null 2>&1; then PKG_MGR=dnf
elif command -v yum     >/dev/null 2>&1; then PKG_MGR=yum
elif command -v pacman  >/dev/null 2>&1; then PKG_MGR=pacman
elif command -v zypper  >/dev/null 2>&1; then PKG_MGR=zypper
elif command -v apk     >/dev/null 2>&1; then PKG_MGR=apk
else
  fail "Could not detect a supported package manager (apt/dnf/yum/pacman/zypper/apk) on this system."
  fail "Install Go, Node.js 18+, MariaDB, and a Chromium-based browser manually, then run: go build -o bbtool-server ./cmd/server"
  exit 1
fi
log "Detected package manager: $PKG_MGR"

os_install() {
  case "$PKG_MGR" in
    apt)    as_root apt-get install -y "$@" ;;
    dnf)    as_root dnf install -y "$@" ;;
    yum)    as_root yum install -y "$@" ;;
    pacman) as_root pacman -S --noconfirm --needed "$@" ;;
    zypper) as_root zypper --non-interactive install --no-recommends "$@" ;;
    apk)    as_root apk add --no-cache "$@" ;;
  esac
}

case "$PKG_MGR" in
  apt)
    BASE_PKGS="curl wget git ca-certificates build-essential xz-utils"
    MARIADB_PKGS="mariadb-server mariadb-client"
    CHROMIUM_PKGS="chromium chromium-browser"
    RUBY_PKGS="ruby-full ruby-dev"
    LIBCURL_PKGS="libcurl4-openssl-dev"
    ;;
  dnf|yum)
    BASE_PKGS="curl wget git ca-certificates gcc gcc-c++ make xz"
    MARIADB_PKGS="mariadb-server"
    CHROMIUM_PKGS="chromium"
    RUBY_PKGS="ruby ruby-devel"
    LIBCURL_PKGS="libcurl-devel"
    ;;
  pacman)
    BASE_PKGS="curl wget git ca-certificates base-devel xz"
    MARIADB_PKGS="mariadb"
    CHROMIUM_PKGS="chromium"
    RUBY_PKGS="ruby"
    LIBCURL_PKGS="curl"
    ;;
  zypper)
    BASE_PKGS="curl wget git ca-certificates gcc gcc-c++ make xz"
    MARIADB_PKGS="mariadb"
    CHROMIUM_PKGS="chromium"
    RUBY_PKGS="ruby ruby-devel"
    LIBCURL_PKGS="libcurl-devel"
    ;;
  apk)
    BASE_PKGS="curl wget git ca-certificates build-base bash xz"
    MARIADB_PKGS="mariadb mariadb-client"
    CHROMIUM_PKGS="chromium"
    RUBY_PKGS="ruby ruby-dev"
    LIBCURL_PKGS="curl-dev"
    ;;
esac
NMAP_PKG="nmap"

# ---------------------------------------------------------------------
# 1. Refresh package metadata (+ best-effort EPEL on RHEL-family, which
#    several optional packages -- sqlmap, amass -- only exist under)
# ---------------------------------------------------------------------
refresh_pkg_db() {
  case "$PKG_MGR" in
    apt)    as_root apt-get update -y ;;
    dnf)    as_root dnf makecache -y || true ;;
    yum)    as_root yum makecache -y || true ;;
    pacman) as_root pacman -Sy --noconfirm ;;
    zypper) as_root zypper --non-interactive refresh ;;
    apk)    as_root apk update ;;
  esac
}
require_step "Refreshing package lists" refresh_pkg_db
if [ "$PKG_MGR" = "dnf" ] || [ "$PKG_MGR" = "yum" ]; then
  as_root "$PKG_MGR" install -y epel-release >/dev/null 2>&1 || true
fi
require_step "Installing base build tools ($BASE_PKGS)" os_install $BASE_PKGS

# ---------------------------------------------------------------------
# 2. Go -- exact version pinned by go.mod, installed from the official
#    upstream tarball (works identically on every distro/arch; distro
#    `golang` packages are almost always older than go.mod wants).
# ---------------------------------------------------------------------
install_go() {
  local want_version arch
  want_version="$(grep -E '^go [0-9]+\.[0-9]+(\.[0-9]+)?$' go.mod | awk '{print $2}')"
  [ -n "$want_version" ] || want_version="1.26.1"

  case "$(uname -m)" in
    x86_64)  arch="amd64" ;;
    aarch64) arch="arm64" ;;
    armv7l)  arch="armv6l" ;;
    *) fail "Unsupported architecture for the Go tarball: $(uname -m) -- install Go $want_version manually from https://go.dev/dl/ and re-run"; return 1 ;;
  esac

  if command -v go >/dev/null 2>&1 && go version 2>/dev/null | grep -q "go${want_version}"; then
    log "Go ${want_version} already installed, skipping."
  else
    local tarball="go${want_version}.linux-${arch}.tar.gz" tmpdir
    tmpdir="$(mktemp -d)"
    log "Downloading ${tarball} from go.dev ..."
    if ! curl -fsSL "https://go.dev/dl/${tarball}" -o "${tmpdir}/${tarball}"; then
      fail "Could not download Go ${want_version} for ${arch} from go.dev."
      rm -rf "${tmpdir}"
      return 1
    fi
    as_root rm -rf /usr/local/go
    as_root tar -C /usr/local -xzf "${tmpdir}/${tarball}"
    rm -rf "${tmpdir}"
  fi

  persist_path 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin'
  export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"
  export GOBIN="${GOBIN:-$HOME/go/bin}"
  mkdir -p "$GOBIN"
  command -v go >/dev/null 2>&1
}
require_step "Installing Go (exact version from go.mod)" install_go
log "Go version: $(go version 2>/dev/null)"

# ---------------------------------------------------------------------
# 3. Node.js 18+ (one-time, to build the React/Vite frontend -- the
#    built binary embeds web/dist and needs nothing from Node at
#    runtime after this).
# ---------------------------------------------------------------------
node_version_ok() {
  command -v node >/dev/null 2>&1 || return 1
  local major
  major="$(node -v 2>/dev/null | sed 's/^v//' | cut -d. -f1)"
  [ "${major:-0}" -ge 18 ] 2>/dev/null
}
install_node_tarball() {
  local node_arch listing fname url tmp destdir extracted
  case "$(uname -m)" in
    x86_64)  node_arch="x64" ;;
    aarch64) node_arch="arm64" ;;
    *) fail "Unsupported architecture for the Node.js tarball: $(uname -m)"; return 1 ;;
  esac
  log "Falling back to the official nodejs.org binary tarball (20.x LTS)"
  listing="$(curl -fsSL https://nodejs.org/dist/latest-v20.x/)" || { fail "Could not reach nodejs.org"; return 1; }
  fname="$(printf '%s' "$listing" | grep -oE "node-v20\.[0-9]+\.[0-9]+-linux-${node_arch}\.tar\.xz" | head -1)"
  [ -n "$fname" ] || { fail "Could not find a Node 20.x linux-${node_arch} tarball listing on nodejs.org"; return 1; }
  url="https://nodejs.org/dist/latest-v20.x/${fname}"
  tmp="$(mktemp -d)"
  log "Downloading ${fname} ..."
  curl -fsSL "$url" -o "$tmp/$fname" || { fail "Download failed: $url"; rm -rf "$tmp"; return 1; }
  destdir="/usr/local/lib/nodejs"
  as_root mkdir -p "$destdir"
  as_root tar -xJf "$tmp/$fname" -C "$destdir"
  rm -rf "$tmp"
  extracted="${fname%.tar.xz}"
  persist_path "export PATH=\$PATH:${destdir}/${extracted}/bin"
  export PATH="$PATH:${destdir}/${extracted}/bin"
}
install_node() {
  if node_version_ok; then
    log "Node $(node -v) already installed (>=18), skipping."
    return 0
  fi
  case "$PKG_MGR" in
    apt)
      curl -fsSL https://deb.nodesource.com/setup_20.x | as_root bash - >/dev/null 2>&1
      os_install nodejs
      ;;
    dnf|yum)
      curl -fsSL https://rpm.nodesource.com/setup_20.x | as_root bash - >/dev/null 2>&1
      os_install nodejs
      ;;
    pacman|apk)
      os_install nodejs npm
      ;;
    zypper)
      os_install nodejs20 npm20 2>/dev/null || true
      ;;
  esac
  if node_version_ok; then return 0; fi
  if [ "$PKG_MGR" = "apk" ]; then
    fail "Alpine's own nodejs/npm package is too old (<18) and nodejs.org's official tarball is glibc-only (won't run on musl) -- upgrade Alpine or install Node 18+ manually."
    return 1
  fi
  install_node_tarball
  node_version_ok
}
require_step "Installing Node.js 18+ / npm" install_node
log "Node version: $(node -v 2>/dev/null), npm version: $(npm -v 2>/dev/null)"

# ---------------------------------------------------------------------
# 4. MariaDB -- bbtool's only storage backend. On a machine with NO
#    existing MySQL/MariaDB, installs one fresh and creates a
#    root@127.0.0.1 account with an EMPTY password so bbtool's default
#    DSN (root:@tcp(127.0.0.1:3306)/bbtool) works with zero extra
#    config. On a machine that ALREADY has a server running or
#    installed, that server is never reinstalled, restarted, or have
#    its password silently overwritten -- if its root account needs a
#    real password, this prompts for it once and writes bbtool.env so
#    bbtool-server picks it up automatically. The database itself is
#    left completely empty either way -- bbtool's own Go code
#    (internal/store) runs "CREATE DATABASE IF NOT EXISTS" and "CREATE
#    TABLE IF NOT EXISTS" for every table the first time it connects,
#    so there is no separate schema file to run anywhere in this
#    script.
# ---------------------------------------------------------------------
db_cli() { command -v mariadb 2>/dev/null || command -v mysql 2>/dev/null; }

mariadb_service_already_installed() {
  command -v mariadbd >/dev/null 2>&1 && return 0
  command -v mysqld >/dev/null 2>&1 && return 0
  [ -d /var/lib/mysql ] && [ -n "$(as_root ls -A /var/lib/mysql 2>/dev/null)" ] && return 0
  if command -v systemctl >/dev/null 2>&1; then
    systemctl list-unit-files 2>/dev/null | grep -qE '^(mariadb|mysql|mysqld)\.service' && return 0
  fi
  return 1
}

init_mariadb_datadir() {
  local datadir="/var/lib/mysql"
  if [ -z "$(as_root ls -A "$datadir" 2>/dev/null)" ]; then
    log "Initializing MariaDB data directory ($datadir)"
    as_root mkdir -p "$datadir"
    if command -v mariadb-install-db >/dev/null 2>&1; then
      as_root mariadb-install-db --user=mysql --basedir=/usr --datadir="$datadir" >/dev/null 2>&1
    elif command -v mysql_install_db >/dev/null 2>&1; then
      as_root mysql_install_db --user=mysql --basedir=/usr --datadir="$datadir" >/dev/null 2>&1
    fi
  fi
}
start_mariadb_service() {
  local svc found=""
  for svc in mariadb mysql mysqld; do
    if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q "^${svc}\.service"; then
      as_root systemctl enable "$svc" >/dev/null 2>&1
      as_root systemctl start "$svc"
      found="$svc"; break
    elif command -v rc-service >/dev/null 2>&1 && [ -f "/etc/init.d/$svc" ]; then
      as_root rc-update add "$svc" default >/dev/null 2>&1
      as_root rc-service "$svc" start
      found="$svc"; break
    elif command -v service >/dev/null 2>&1 && [ -f "/etc/init.d/$svc" ]; then
      as_root service "$svc" start
      found="$svc"; break
    fi
  done
  [ -n "$found" ] || { fail "Could not find/start a MariaDB service (tried mariadb/mysql/mysqld)"; return 1; }

  local tries=0
  until as_root "$(db_cli)" -e "SELECT 1" >/dev/null 2>&1 || [ "$tries" -ge 20 ]; do
    sleep 1; tries=$((tries + 1))
  done
  [ "$tries" -lt 20 ]
}
configure_mariadb_root_account() {
  # A TCP connection to 127.0.0.1 can authenticate against either the
  # 'root'@'127.0.0.1' grant entry OR the 'root'@'localhost' one,
  # depending on the distro's own name-resolution configuration -- both
  # are kept in sync here so bbtool's connection works regardless of
  # which one actually gets matched. Only reached when root ALREADY
  # accepts an empty password (see mariadb_root_probe below), so this
  # never overwrites a real pre-existing password -- it only confirms
  # both accounts/grants exist, which is a no-op if they already do.
  as_root "$(db_cli)" -e "
    CREATE USER IF NOT EXISTS 'root'@'127.0.0.1' IDENTIFIED BY '';
    ALTER USER 'root'@'127.0.0.1' IDENTIFIED BY '';
    GRANT ALL PRIVILEGES ON *.* TO 'root'@'127.0.0.1' WITH GRANT OPTION;
    ALTER USER 'root'@'localhost' IDENTIFIED BY '';
    GRANT ALL PRIVILEGES ON *.* TO 'root'@'localhost' WITH GRANT OPTION;
    FLUSH PRIVILEGES;
  "
}

mariadb_root_probe() {
  as_root "$(db_cli)" -u root -e "SELECT 1" >/dev/null 2>&1
}
write_db_credential_file() {
  local pass="$1" f="$REPO_ROOT/bbtool.env"
  printf '# generated by install_linux.sh -- holds the REAL root password for the\n# pre-existing MySQL/MariaDB server this machine already had.\n# If that password ever changes, just edit the line below -- nothing\n# else needs updating. Picked up automatically by this script and by a\n# manual "source bbtool.env && ./bbtool-server".\nexport BBTOOL_DB="root:%s@tcp(127.0.0.1:3306)/bbtool"\n' "$pass" > "$f"
  chmod 600 "$f"
  echo "$f"
}
# Called once a MySQL-protocol server is confirmed listening on 3306 --
# ours, freshly installed, or pre-existing. NEVER alters a password;
# only probes with one already known (empty) or one the user types in.
handle_existing_db_credentials() {
  if mariadb_root_probe; then
    log "root@127.0.0.1 (or root@localhost) already accepts bbtool's default empty-password connection -- nothing to configure."
    configure_mariadb_root_account
    return 0
  fi

  warn "A MySQL/MariaDB server is already running on 127.0.0.1:3306, and its root account does NOT accept an empty password."
  warn "This looks like a pre-existing database this script did not create -- its password is left untouched."

  if [ -t 0 ]; then
    local pass tries=0
    while [ "$tries" -lt 3 ]; do
      read -r -s -p "Enter the existing root password for this MySQL/MariaDB server (so bbtool can be pointed at it): " pass
      echo ""
      if "$(db_cli)" -u root -p"$pass" -e "SELECT 1" >/dev/null 2>&1; then
        local f
        f="$(write_db_credential_file "$pass")"
        log "Password verified. Saved to: $f"
        log "bbtool-server will pick this up automatically on startup (this script sources it below)."
        log "If this password ever changes later, just edit the BBTOOL_DB line in that one file -- nothing else needs updating."
        return 0
      fi
      warn "That password didn't work against this server. Try again ($((tries + 1))/3)."
      tries=$((tries + 1))
    done
    warn "Giving up on interactive password entry after 3 attempts."
  fi

  warn "bbtool-server needs BBTOOL_DB set to this server's real credentials before it will start correctly."
  warn "Set it yourself, e.g.: export BBTOOL_DB='root:YOUR_PASSWORD@tcp(127.0.0.1:3306)/bbtool'"
  warn "or add that exact line to $REPO_ROOT/bbtool.env -- this script (and bbtool-server's own future restarts) sources that file automatically if present."
  return 0   # not a hard install failure -- bbtool itself gives its own clear connection error until BBTOOL_DB is fixed
}

install_mariadb() {
  if port_in_use 3306; then
    log "Something is already listening on 127.0.0.1:3306 -- leaving the existing server installation and service exactly as-is (not installing, not restarting)."
    handle_existing_db_credentials
    return 0
  fi

  if mariadb_service_already_installed; then
    log "MariaDB/MySQL is already installed but not currently running -- starting it, not reinstalling it."
  else
    os_install $MARIADB_PKGS || return 1
    init_mariadb_datadir
  fi

  start_mariadb_service || return 1
  handle_existing_db_credentials
}
require_step "Installing + configuring MariaDB (database left empty -- bbtool creates its own schema on first run; a pre-existing server is never reinstalled/restarted)" install_mariadb

# ---------------------------------------------------------------------
# 5. Chromium/Chrome -- go-rod's headless-browser engine for
#    authenticated crawling, XSS verification, file-upload testing, the
#    visible-browser demo. A REAL installed browser here is what stops
#    go-rod from auto-downloading one into memory on first launch,
#    which can otherwise cause an out-of-memory crash on a constrained
#    host.
# ---------------------------------------------------------------------
have_working_chromium() {
  local bin
  for bin in chromium chromium-browser google-chrome google-chrome-stable; do
    if command -v "$bin" >/dev/null 2>&1 && timeout 5 "$bin" --version >/dev/null 2>&1; then
      return 0
    fi
  done
  return 1
}
install_chromium() {
  have_working_chromium && { log "A working Chromium/Chrome browser is already installed, skipping."; return 0; }

  # Each candidate name tried as its OWN install command -- apt
  # validates every package name up front and aborts the WHOLE command
  # (installing nothing) if even one doesn't exist on this release, so
  # "chromium chromium-browser" as one command can silently prevent
  # chromium itself from ever being installed.
  local pkg
  for pkg in $CHROMIUM_PKGS; do
    os_install "$pkg" 2>/dev/null
  done
  have_working_chromium && return 0

  if [ "$PKG_MGR" = "dnf" ] || [ "$PKG_MGR" = "yum" ]; then
    as_root "$PKG_MGR" install -y epel-release >/dev/null 2>&1 || true
    os_install chromium 2>/dev/null
    have_working_chromium && return 0
  fi

  # Google Chrome direct-download fallback (x86_64 only -- Google
  # doesn't ship a Linux arm64 build) for distros with no Chromium
  # package at all in their default repos.
  if [ "$(uname -m)" = "x86_64" ]; then
    local tmp
    case "$PKG_MGR" in
      apt)
        tmp="$(mktemp -d)"
        if curl -fsSL -o "$tmp/chrome.deb" https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb; then
          as_root apt-get install -y "$tmp/chrome.deb"
        fi
        rm -rf "$tmp"
        ;;
      dnf|yum)
        tmp="$(mktemp -d)"
        if curl -fsSL -o "$tmp/chrome.rpm" https://dl.google.com/linux/direct/google-chrome-stable_current_x86_64.rpm; then
          as_root "$PKG_MGR" install -y "$tmp/chrome.rpm"
        fi
        rm -rf "$tmp"
        ;;
    esac
    have_working_chromium && return 0
  fi

  fail "No Chromium/Chrome package available for this distro/arch via any method tried."
  fail "Install one manually (a snap/flatpak chromium works too) and re-run this script."
  return 1
}
require_step "Installing a Chromium/Chrome browser (go-rod's headless engine)" install_chromium

# ---------------------------------------------------------------------
# 6. Optional recon-tool dependencies -- bbtool degrades gracefully (a
#    log line + reduced coverage for that one check) if any of these
#    are missing.
# ---------------------------------------------------------------------
optional_step "Installing Ruby + libcurl headers (needed by wpscan's native gems)" \
  os_install $RUBY_PKGS $LIBCURL_PKGS
optional_step "Installing nmap (port-scan phase)" os_install $NMAP_PKG

install_sqlmap() {
  command -v sqlmap >/dev/null 2>&1 && return 0
  os_install sqlmap 2>/dev/null
  command -v sqlmap >/dev/null 2>&1 && return 0
  log "sqlmap not packaged for this distro -- installing straight from its git repo instead"
  local dir="/opt/bbtool-sqlmap"
  if [ -d "$dir/.git" ]; then
    as_root git -C "$dir" pull --ff-only --quiet || true
  else
    as_root git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git "$dir" || return 1
  fi
  printf '#!/usr/bin/env bash\nexec python3 "%s/sqlmap.py" "$@"\n' "$dir" | as_root tee /usr/local/bin/sqlmap >/dev/null
  as_root chmod +x /usr/local/bin/sqlmap
  command -v sqlmap >/dev/null 2>&1
}
optional_step "Installing python3 (needed by sqlmap)" os_install python3
optional_step "Installing sqlmap (Hand-to-Hand-Exploit auto-run on confirmed blind SQLi)" install_sqlmap

install_wpscan() {
  command -v wpscan >/dev/null 2>&1 && return 0
  os_install wpscan 2>/dev/null
  command -v wpscan >/dev/null 2>&1 && return 0
  command -v gem >/dev/null 2>&1 || return 1
  as_root gem install wpscan --no-document
}
optional_step "Installing wpscan (WordPress-specific enumeration)" install_wpscan

install_amass() {
  command -v amass >/dev/null 2>&1 && return 0
  os_install amass 2>/dev/null
  command -v amass >/dev/null 2>&1 && return 0
  go install -v github.com/owasp-amass/amass/v4/cmd/amass@latest
}
optional_step "Installing amass (extra subdomain-enumeration source)" install_amass
optional_step "Installing nuclei (DAST/CVE template scanning)" \
  go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
optional_step "Installing subfinder (primary subdomain-enumeration source)" \
  go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
optional_step "Installing webanalyze (Wappalyzer-database tech detection)" \
  go install github.com/rverton/webanalyze/cmd/webanalyze@latest

echo ""
log "Recon-tool install summary (a 'not found' only disables that ONE optional check -- everything else still runs):"
for tool in nmap sqlmap wpscan amass nuclei subfinder webanalyze; do
  if command -v "$tool" >/dev/null 2>&1; then
    log "  $tool: found ($(command -v "$tool"))"
  else
    warn "  $tool: NOT FOUND on PATH"
  fi
done
if have_working_chromium; then
  log "  browser: found ($(command -v chromium || command -v chromium-browser || command -v google-chrome || command -v google-chrome-stable))"
fi
echo ""

# ---------------------------------------------------------------------
# 7. Build the frontend (one-time -- web/dist is .gitignore'd, the Go
#    binary embeds it via go:embed, nothing from Node is needed at
#    runtime after this).
# ---------------------------------------------------------------------
build_frontend() {
  cd "$REPO_ROOT/web" || return 1
  npm install && npm run build
  cd "$REPO_ROOT" || return 1
}
require_step "Building the web frontend (npm install && npm run build)" build_frontend

# ---------------------------------------------------------------------
# 8. Build the bbtool server binary.
# ---------------------------------------------------------------------
require_step "Building the bbtool server binary" \
  go build -o "$REPO_ROOT/bbtool-server" "$REPO_ROOT/cmd/server"

# ---------------------------------------------------------------------
# 9. Start the server itself and wait for it to come up -- this is
#    also what actually creates the (still-empty) database and its
#    schema, via internal/store's own CREATE DATABASE/CREATE TABLE IF
#    NOT EXISTS calls on first connect.
# ---------------------------------------------------------------------
ADDR="${BBTOOL_ADDR:-:9090}"
PORT="${ADDR##*:}"
start_server() {
  if port_in_use "$PORT"; then
    warn "Port $PORT is already in use -- assuming a bbtool-server instance (or something else) is already listening there."
    return 0
  fi
  cd "$REPO_ROOT" || return 1
  if [ -f "$REPO_ROOT/bbtool.env" ]; then
    log "Loading DB credentials from $REPO_ROOT/bbtool.env"
    # shellcheck disable=SC1091
    . "$REPO_ROOT/bbtool.env"
  fi
  nohup "$REPO_ROOT/bbtool-server" > "$REPO_ROOT/bbtool.log" 2>&1 &
  local server_pid=$!
  disown
  # 180s, not 30s: a cold first run does a nuclei template update (its
  # own internal timeout in main.go is 2 minutes by itself), a
  # webanalyze database fetch, and the first-ever MariaDB schema
  # creation, all before the port binds -- a slow network/disk can
  # legitimately take longer than 30s for that. Found live: an earlier
  # 90s wait here was SHORTER than nuclei's own 2-minute update budget,
  # so this step falsely reported failure on a normal slow-connection
  # run where the server was healthy and about to come up fine.
  local tries=0
  until port_in_use "$PORT" || [ "$tries" -ge 180 ]; do
    sleep 1; tries=$((tries + 1))
  done
  if port_in_use "$PORT"; then return 0; fi
  if kill -0 "$server_pid" 2>/dev/null; then
    fail "bbtool-server (pid $server_pid) is still running but hasn't bound port $PORT after 180s."
    fail "It may just need more time on a slow connection -- check manually: curl -I http://localhost:$PORT"
  else
    fail "bbtool-server exited before binding port $PORT."
  fi
  fail "Last lines of $REPO_ROOT/bbtool.log:"
  tail -n 20 "$REPO_ROOT/bbtool.log" 2>/dev/null | sed 's/^/    /'
  return 1
}
require_step "Starting bbtool-server (also creates the empty database's schema on first connect)" start_server

echo ""
banner "=========================================================="
banner " bbtool install complete -- server is RUNNING"
banner "=========================================================="
echo ""
echo "  >>> http://localhost:${PORT} <<<"
echo ""
echo "  Logs:   $REPO_ROOT/bbtool.log"
echo "  Stop:   pkill -f '$REPO_ROOT/bbtool-server'"
echo "  Start again later: cd $REPO_ROOT && ./bbtool-server &"
echo ""
if [ -f "$REPO_ROOT/bbtool.env" ]; then
  log "A pre-existing MySQL/MariaDB root password was configured above and saved to $REPO_ROOT/bbtool.env (not committed to git)."
  log "Any future manual start needs it sourced first: source bbtool.env && ./bbtool-server &"
  echo ""
fi
if [ "${#MISSING_OPTIONAL[@]}" -gt 0 ]; then
  warn "Everything core is installed and running. These optional steps didn't succeed (bbtool still works, just without that one feature):"
  for item in "${MISSING_OPTIONAL[@]}"; do
    warn "  - $item"
  done
  echo ""
fi
echo "  Optional environment variables (set before starting bbtool-server to enable, none required):"
echo "    BBTOOL_GOOGLE_API_KEY + BBTOOL_GOOGLE_CSE_ID       -- Google dorking"
echo "    BBTOOL_NVD_API_KEY                                 -- higher CVE-lookup rate limit"
echo "    BBTOOL_WPSCAN_API_TOKEN                            -- real CVE data in wpscan findings"
echo "    BBTOOL_INTERACTSH_SERVER + BBTOOL_INTERACTSH_TOKEN -- self-hosted OOB server for nuclei"
echo "    BBTOOL_VISIBLE_BROWSER=1                           -- run authcrawl browser headed, not headless"
echo "    BBTOOL_PROXY                                       -- route requests through Burp/ZAP/mitmproxy"
echo "    BBTOOL_DB                                          -- override the default MySQL DSN"
echo "    BBTOOL_ADDR                                        -- listen address (default :9090)"
echo "    BBTOOL_MAX_BROWSER_TABS                            -- cap on concurrent headless-browser tabs (low-RAM machines)"
echo "    BBTOOL_OOB_DOMAIN + BBTOOL_OOB_PUBLIC_IP           -- native OOB listener (blind SSRF/RCE/log4shell confirm without Burp)"
echo "      BBTOOL_OOB_DNS_ADDR / BBTOOL_OOB_HTTP_ADDR       --   its listen ports (default :53 / :80)"
echo "      BBTOOL_OOB_LDAP_ADDR / BBTOOL_OOB_CLASS_HTTP_ADDR --   log4shell aggressive-exploit LDAP + class server"
echo ""
echo "  Live Browser: tick \"Live Browser\" on the New Scan form to watch every request each check sends,"
echo "  live, in the right-side pane of the scan page. Every request is stored in MySQL (table"
echo "  live_requests, created automatically) so the whole scan stays browsable after it ends or a"
echo "  restart -- it grows with scan size and is deleted together with the scan."
echo ""
echo "  New shell needs the PATH updates (Go/Node)? run: source $BBTOOL_PROFILE"
echo ""
