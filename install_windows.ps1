#Requires -RunAsAdministrator
<#
.SYNOPSIS
  One-shot installer for bbtool on Windows.

.DESCRIPTION
  Run this from the root of a cloned bbtool repo (the directory that
  contains go.mod), from an elevated PowerShell prompt:

      powershell -ExecutionPolicy Bypass -File install_windows.ps1

  It installs every dependency bbtool needs (Go, Node.js, MariaDB, a
  Chromium-based browser for go-rod, optional recon tools), sets up a
  local MariaDB instance with the database left EMPTY -- the schema
  itself is created automatically by bbtool's own Go code the first
  time it connects, so this script never runs a separate SQL file --
  builds the frontend and the server binary, then starts the server
  and prints the running URL.

  Safe to re-run: anything already installed/configured is detected
  and skipped. A REQUIRED step (Go, Node, MariaDB, a browser) aborts
  the script with a clear error on failure. An OPTIONAL step (a recon
  tool bbtool degrades gracefully without) just warns and continues.
#>

$ErrorActionPreference = 'Continue'
$script:MissingOptional = @()

function Write-Log($msg)   { Write-Host "[+] $msg" -ForegroundColor Green }
function Write-Warn2($msg) { Write-Host "[!] $msg" -ForegroundColor Yellow }
function Write-Fail($msg)  { Write-Host "[x] $msg" -ForegroundColor Red }
function Write-Banner($msg){ Write-Host $msg -ForegroundColor Cyan }

function Invoke-RequiredStep {
    param([string]$Description, [scriptblock]$Action)
    Write-Log $Description
    $ok = $false
    try { $ok = (& $Action) } catch { Write-Fail "    $($_.Exception.Message)" }
    if ($ok -ne $true) {
        Write-Fail "REQUIRED step failed: $Description"
        Write-Fail "Fix the error above and re-run this script -- it is safe to run multiple times."
        exit 1
    }
}

function Invoke-OptionalStep {
    param([string]$Description, [scriptblock]$Action)
    Write-Log $Description
    $ok = $false
    try { $ok = (& $Action) } catch { Write-Warn2 "    $($_.Exception.Message)" }
    if ($ok -ne $true) {
        Write-Warn2 "Optional step didn't succeed, continuing anyway: $Description"
        Write-Warn2 "bbtool runs fine without this -- it just skips the one feature that needs it."
        $script:MissingOptional += $Description
    }
}

function Update-SessionPath {
    $machine = [System.Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user    = [System.Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$machine;$user"
}

function Add-PersistentPath([string]$Dir) {
    if (-not (Test-Path $Dir)) { return }
    $machine = [System.Environment]::GetEnvironmentVariable('Path', 'Machine')
    if ($machine -notlike "*$Dir*") {
        [System.Environment]::SetEnvironmentVariable('Path', "$machine;$Dir", 'Machine')
    }
    if ($env:Path -notlike "*$Dir*") { $env:Path += ";$Dir" }
}

function Test-TcpPort {
    param([int]$Port, [string]$TargetHost = '127.0.0.1', [int]$TimeoutMs = 1000)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($TargetHost, $Port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if ($ok -and $client.Connected) { $client.Close(); return $true }
        $client.Dispose()
        return $false
    } catch { return $false }
}

function Invoke-WingetInstall {
    param([string]$Id, [string]$Override)
    $args = @('install', '--id', $Id, '-e', '--silent',
              '--accept-package-agreements', '--accept-source-agreements',
              '--disable-interactivity')
    if ($Override) { $args += @('--override', $Override) }
    & winget @args 2>&1 | ForEach-Object { Write-Host "    $_" }
}

# -----------------------------------------------------------------
# Must be run from the bbtool repo root, elevated, with winget present
# -----------------------------------------------------------------
if (-not (Test-Path 'go.mod') -or -not (Select-String -Path 'go.mod' -Pattern '^module bbtool$' -Quiet)) {
    Write-Fail "This doesn't look like the bbtool repo root (no go.mod with 'module bbtool' here)."
    Write-Fail "cd into the directory containing go.mod first, then run this script again."
    exit 1
}
$RepoRoot = (Get-Location).Path

if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Write-Fail "winget (the Windows Package Manager) isn't available on this machine."
    Write-Fail "Install 'App Installer' from the Microsoft Store, then re-run this script:"
    Write-Fail "  https://apps.microsoft.com/detail/9nblggh4nns1"
    exit 1
}

Write-Host ""
Write-Banner "=========================================================="
Write-Banner " bbtool Windows installer -- repo root: $RepoRoot"
Write-Banner "=========================================================="
Write-Host ""

# -----------------------------------------------------------------
# 1. Go -- winget always installs the latest packaged Go, which may be
#    newer than go.mod's own "go X.Y" directive. That's fine: Go's own
#    GOTOOLCHAIN=auto behavior (the default since Go 1.21) transparently
#    downloads and uses an exact matching toolchain on first build if
#    go.mod asks for something the installed `go` binary doesn't cover,
#    so no manual version-pinning dance is needed on this platform.
# -----------------------------------------------------------------
Invoke-RequiredStep "Installing Go" {
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        Invoke-WingetInstall -Id 'GoLang.Go'
        Update-SessionPath
    }
    $goBin = Join-Path $env:USERPROFILE 'go\bin'
    New-Item -ItemType Directory -Force -Path $goBin | Out-Null
    Add-PersistentPath $goBin
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) { return $false }
    Write-Host "    $(go version)"
    return $true
}

# -----------------------------------------------------------------
# 2. Node.js 18+ (one-time, to build the React/Vite frontend -- the
#    built binary embeds web/dist and needs nothing from Node at
#    runtime after this).
# -----------------------------------------------------------------
function Test-NodeOk {
    $n = Get-Command node -ErrorAction SilentlyContinue
    if (-not $n) { return $false }
    $major = ((& node -v) -replace '^v', '').Split('.')[0]
    return ([int]$major -ge 18)
}
Invoke-RequiredStep "Installing Node.js 18+ / npm" {
    if (-not (Test-NodeOk)) {
        Invoke-WingetInstall -Id 'OpenJS.NodeJS'
        Update-SessionPath
    }
    if (-not (Test-NodeOk)) { return $false }
    Write-Host "    node $(node -v), npm $(npm -v)"
    return $true
}

# -----------------------------------------------------------------
# 3. MariaDB -- bbtool's only storage backend. On a machine with NO
#    existing MySQL/MariaDB, installs one fresh with no PASSWORD
#    property set, which leaves the root account's password at its
#    true installer default: EMPTY -- exactly what bbtool's default DSN
#    (root:@tcp(127.0.0.1:3306)/bbtool) expects, with zero extra
#    config. On a machine that ALREADY has a server running or
#    installed, that server is never reinstalled, restarted, or has its
#    password silently overwritten -- if its root account needs a real
#    password, this prompts for it once and writes bbtool.env.ps1 so
#    bbtool-server picks it up automatically. The database itself is
#    left completely empty either way -- bbtool's own Go code
#    (internal/store) runs "CREATE DATABASE IF NOT EXISTS" and "CREATE
#    TABLE IF NOT EXISTS" for every table the first time it connects,
#    so there is no separate schema file anywhere in this script.
# -----------------------------------------------------------------
function Find-DbCli {
    $cli = Get-ChildItem "$env:ProgramFiles\MariaDB*\bin\mariadb.exe", "$env:ProgramFiles\MariaDB*\bin\mysql.exe" `
               -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
    if (-not $cli) {
        # A pre-existing MySQL (not MariaDB) install is also fine -- bbtool
        # just needs a MySQL-wire-protocol-compatible server on 127.0.0.1:3306.
        $cli = Get-ChildItem "$env:ProgramFiles\MySQL\*\bin\mysql.exe" -ErrorAction SilentlyContinue |
               Select-Object -First 1 -ExpandProperty FullName
    }
    return $cli
}
function Test-MariaRootEmptyPassword([string]$Cli) {
    & $Cli -u root -e "SELECT 1" 2>&1 | Out-Null
    return ($LASTEXITCODE -eq 0)
}
function Set-MariaRootEmptyAccounts([string]$Cli) {
    # Both the 'root'@'127.0.0.1' AND 'root'@'localhost' grant entries are
    # kept in sync here -- depending on how a given install resolves
    # loopback connections, bbtool's TCP connection to 127.0.0.1 could
    # authenticate against either one. Only reached when root ALREADY
    # accepts an empty password, so this never overwrites a real
    # pre-existing password -- it only confirms both accounts/grants
    # exist, which is a no-op if they already do.
    $sql = @"
CREATE USER IF NOT EXISTS 'root'@'127.0.0.1' IDENTIFIED BY '';
ALTER USER 'root'@'127.0.0.1' IDENTIFIED BY '';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'127.0.0.1' WITH GRANT OPTION;
ALTER USER 'root'@'localhost' IDENTIFIED BY '';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'localhost' WITH GRANT OPTION;
FLUSH PRIVILEGES;
"@
    & $Cli -u root -e $sql 2>&1 | ForEach-Object { Write-Host "    $_" }
}
function Write-DbCredentialFile([string]$Password) {
    $f = Join-Path $RepoRoot 'bbtool.env.ps1'
    $escaped = $Password.Replace('"', '`"').Replace('$', '`$')
    @"
# generated by install_windows.ps1 -- holds the REAL root password for the
# pre-existing MariaDB/MySQL server this machine already had.
# If that password ever changes, just edit the line below -- nothing else
# needs updating. Dot-source this before any manual start:
#   . .\bbtool.env.ps1 ; .\bbtool-server.exe
`$env:BBTOOL_DB = "root:$escaped@tcp(127.0.0.1:3306)/bbtool"
"@ | Set-Content -Path $f
    return $f
}
# Called once a MySQL-protocol server is confirmed listening on 3306 --
# ours, freshly installed, or pre-existing. NEVER alters a password;
# only probes with one already known (empty) or one the user types in.
function Resolve-ExistingDbCredentials {
    $cli = Find-DbCli
    if (-not $cli) {
        Write-Warn2 "    Something is listening on 3306 but no mariadb.exe/mysql.exe client was found under Program Files to probe/configure it."
        Write-Warn2 "    If bbtool-server can't connect, set `$env:BBTOOL_DB yourself to match this server's real credentials."
        return
    }
    if (Test-MariaRootEmptyPassword $cli) {
        Write-Host "    root@127.0.0.1 (or root@localhost) already accepts bbtool's default empty-password connection -- nothing to configure."
        Set-MariaRootEmptyAccounts $cli
        return
    }

    Write-Warn2 "    A MySQL/MariaDB server is already running on 127.0.0.1:3306, and its root account does NOT accept an empty password."
    Write-Warn2 "    This looks like a pre-existing database this script did not create -- its password is left untouched."

    if ([Console]::IsInputRedirected) {
        Write-Warn2 "    No interactive console available here to prompt for it."
    } else {
        for ($i = 0; $i -lt 3; $i++) {
            $secure = Read-Host "    Enter the existing root password for this MySQL/MariaDB server (so bbtool can be pointed at it)" -AsSecureString
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
            $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            & $cli -u root "-p$plain" -e "SELECT 1" 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $f = Write-DbCredentialFile $plain
                Write-Log "    Password verified. Saved to: $f"
                Write-Log "    bbtool-server will pick this up automatically on startup (this script dot-sources it below)."
                Write-Log "    If this password ever changes later, just edit the `$env:BBTOOL_DB line in that one file -- nothing else needs updating."
                return
            }
            Write-Warn2 "    That password didn't work against this server. Try again ($($i + 1)/3)."
        }
        Write-Warn2 "    Giving up on interactive password entry after 3 attempts."
    }

    Write-Warn2 "    bbtool-server needs `$env:BBTOOL_DB set to this server's real credentials before it will start correctly."
    Write-Warn2 "    Set it yourself, e.g.: `$env:BBTOOL_DB = 'root:YOUR_PASSWORD@tcp(127.0.0.1:3306)/bbtool'"
    Write-Warn2 "    or add that exact line to $(Join-Path $RepoRoot 'bbtool.env.ps1') -- this script (and bbtool-server's own future restarts) dot-sources that file automatically if present."
}

Invoke-RequiredStep "Installing + configuring MariaDB (database left empty -- bbtool creates its own schema on first run; a pre-existing server is never reinstalled/restarted)" {
    if (Test-TcpPort -Port 3306) {
        Write-Log "    Something is already listening on 127.0.0.1:3306 -- leaving the existing server installation and service exactly as-is (not installing, not restarting)."
        Resolve-ExistingDbCredentials
        return $true
    }

    $alreadyInstalled = [bool](Get-Service -Name MariaDB -ErrorAction SilentlyContinue) -or `
        [bool](Get-ChildItem "$env:ProgramFiles\MariaDB*" -ErrorAction SilentlyContinue)
    if ($alreadyInstalled) {
        Write-Log "    MariaDB is already installed but not currently running -- starting it, not reinstalling it."
    } else {
        # SERVICENAME names the Windows service (a service is only created
        # when this is non-empty); ALLOWREMOTEROOTACCESS is required for
        # root to authenticate over TCP (bbtool connects via 127.0.0.1, not
        # a named pipe); UTF8 enables proper unicode storage for scan data.
        Invoke-WingetInstall -Id 'MariaDB.Server' -Override 'SERVICENAME=MariaDB PORT=3306 ALLOWREMOTEROOTACCESS=1 UTF8=1 /qn /norestart'
    }

    $svc = Get-Service -Name MariaDB -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Running') {
        Set-Service -Name MariaDB -StartupType Automatic
        Start-Service -Name MariaDB
    }

    $tries = 0
    while (-not (Test-TcpPort -Port 3306) -and $tries -lt 60) { Start-Sleep -Seconds 1; $tries++ }
    if (-not (Test-TcpPort -Port 3306)) {
        Write-Fail "    MariaDB isn't listening on 127.0.0.1:3306 after 60s -- check: Get-Service MariaDB; Get-EventLog -LogName Application -Source MariaDB -Newest 10"
        return $false
    }

    Resolve-ExistingDbCredentials
    return $true
}

# -----------------------------------------------------------------
# 4. Chromium/Chrome/Edge -- go-rod's headless-browser engine for
#    authenticated crawling, XSS verification, file-upload testing, the
#    visible-browser demo. go-rod's own launcher.LookPath() checks
#    exactly these three install locations on Windows; a REAL installed
#    browser here is what stops it from auto-downloading one into
#    memory on first launch. Edge ships built into Windows 10/11 by
#    default, so this step is almost always already satisfied.
# -----------------------------------------------------------------
Invoke-RequiredStep "Finding/installing a Chromium-based browser (go-rod's headless engine)" {
    $candidates = @(
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Chromium\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Chromium\Application\chrome.exe"
    )
    $found = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($found) { Write-Host "    found: $found"; return $true }

    Invoke-WingetInstall -Id 'Google.Chrome'
    $found = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($found) { Write-Host "    installed: $found"; return $true }
    return $false
}

# -----------------------------------------------------------------
# 5. Optional recon-tool dependencies -- bbtool degrades gracefully (a
#    log line + reduced coverage for that one check) if any of these
#    are missing.
# -----------------------------------------------------------------
Invoke-OptionalStep "Installing nmap (port-scan phase)" {
    if (-not (Get-Command nmap -ErrorAction SilentlyContinue)) {
        Invoke-WingetInstall -Id 'Insecure.Nmap'
        Update-SessionPath
    }
    return [bool](Get-Command nmap -ErrorAction SilentlyContinue)
}

Invoke-OptionalStep "Installing Python 3 (needed by sqlmap)" {
    if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
        Invoke-WingetInstall -Id 'Python.Python.3.13'
        Update-SessionPath
    }
    return [bool](Get-Command python -ErrorAction SilentlyContinue)
}

Invoke-OptionalStep "Installing sqlmap (Hand-to-Hand-Exploit auto-run on confirmed blind SQLi)" {
    if (Get-Command sqlmap -ErrorAction SilentlyContinue) { return $true }
    if (-not (Get-Command python -ErrorAction SilentlyContinue)) { return $false }
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        Invoke-WingetInstall -Id 'Git.Git'
        Update-SessionPath
    }
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { return $false }
    $dir = Join-Path $env:ProgramData 'bbtool-tools\sqlmap'
    if (Test-Path (Join-Path $dir '.git')) {
        git -C $dir pull --ff-only --quiet
    } else {
        New-Item -ItemType Directory -Force -Path (Split-Path $dir) | Out-Null
        git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git $dir
    }
    if (-not (Test-Path (Join-Path $dir 'sqlmap.py'))) { return $false }
    $shimDir = Join-Path $env:ProgramData 'bbtool-tools\bin'
    New-Item -ItemType Directory -Force -Path $shimDir | Out-Null
    Set-Content -Path (Join-Path $shimDir 'sqlmap.cmd') -Value "@echo off`r`npython `"$dir\sqlmap.py`" %*" -Encoding ASCII
    Add-PersistentPath $shimDir
    return [bool](Get-Command sqlmap -ErrorAction SilentlyContinue)
}

Invoke-OptionalStep "Installing Ruby + wpscan gem (WordPress-specific enumeration)" {
    if (-not (Get-Command ruby -ErrorAction SilentlyContinue)) {
        Invoke-WingetInstall -Id 'RubyInstallerTeam.Ruby.3.3'
        Update-SessionPath
    }
    if (-not (Get-Command ruby -ErrorAction SilentlyContinue)) { return $false }
    if (-not (Get-Command wpscan -ErrorAction SilentlyContinue)) {
        gem install wpscan --no-document 2>&1 | ForEach-Object { Write-Host "    $_" }
        Update-SessionPath
    }
    return [bool](Get-Command wpscan -ErrorAction SilentlyContinue)
}

Invoke-OptionalStep "Installing amass (extra subdomain-enumeration source)" {
    if (Get-Command amass -ErrorAction SilentlyContinue) { return $true }
    go install -v github.com/owasp-amass/amass/v4/cmd/amass@latest
    return [bool](Get-Command amass -ErrorAction SilentlyContinue)
}
Invoke-OptionalStep "Installing nuclei (DAST/CVE template scanning)" {
    if (Get-Command nuclei -ErrorAction SilentlyContinue) { return $true }
    go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
    return [bool](Get-Command nuclei -ErrorAction SilentlyContinue)
}
Invoke-OptionalStep "Installing subfinder (primary subdomain-enumeration source)" {
    if (Get-Command subfinder -ErrorAction SilentlyContinue) { return $true }
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    return [bool](Get-Command subfinder -ErrorAction SilentlyContinue)
}
Invoke-OptionalStep "Installing webanalyze (Wappalyzer-database tech detection)" {
    if (Get-Command webanalyze -ErrorAction SilentlyContinue) { return $true }
    go install github.com/rverton/webanalyze/cmd/webanalyze@latest
    return [bool](Get-Command webanalyze -ErrorAction SilentlyContinue)
}

Write-Host ""
Write-Log "Recon-tool install summary (a 'not found' only disables that ONE optional check -- everything else still runs):"
foreach ($tool in @('nmap', 'python', 'sqlmap', 'ruby', 'wpscan', 'amass', 'nuclei', 'subfinder', 'webanalyze')) {
    if (Get-Command $tool -ErrorAction SilentlyContinue) {
        Write-Log "  ${tool}: found ($((Get-Command $tool).Source))"
    } else {
        Write-Warn2 "  ${tool}: NOT FOUND on PATH"
    }
}
Write-Host ""

# -----------------------------------------------------------------
# 6. Build the frontend (one-time -- web/dist is .gitignore'd, the Go
#    binary embeds it via go:embed, nothing from Node is needed at
#    runtime after this).
# -----------------------------------------------------------------
Invoke-RequiredStep "Building the web frontend (npm install && npm run build)" {
    Push-Location (Join-Path $RepoRoot 'web')
    try {
        npm install
        if ($LASTEXITCODE -ne 0) { return $false }
        npm run build
        if ($LASTEXITCODE -ne 0) { return $false }
        return $true
    } finally { Pop-Location }
}

# -----------------------------------------------------------------
# 7. Build the bbtool server binary.
# -----------------------------------------------------------------
Invoke-RequiredStep "Building the bbtool server binary" {
    go build -o (Join-Path $RepoRoot 'bbtool-server.exe') (Join-Path $RepoRoot 'cmd\server')
    return ($LASTEXITCODE -eq 0) -and (Test-Path (Join-Path $RepoRoot 'bbtool-server.exe'))
}

# -----------------------------------------------------------------
# 8. Start the server itself and wait for it to come up -- this is
#    also what actually creates the (still-empty) database and its
#    schema, via internal/store's own CREATE DATABASE/CREATE TABLE IF
#    NOT EXISTS calls on first connect. Runs hidden, matching bbtool's
#    own established restart convention (stdout/stderr to log files,
#    PID tracked for a later stop).
# -----------------------------------------------------------------
$Port = 9090
Invoke-RequiredStep "Starting bbtool-server (also creates the empty database's schema on first connect)" {
    if (Test-TcpPort -Port $Port) {
        Write-Warn2 "    Port $Port is already in use -- assuming a bbtool-server instance (or something else) is already listening there."
        return $true
    }
    $credFile = Join-Path $RepoRoot 'bbtool.env.ps1'
    if (Test-Path $credFile) {
        Write-Host "    Loading DB credentials from $credFile"
        . $credFile
    }
    $stdout = Join-Path $RepoRoot 'bbtool_stdout.log'
    $stderr = Join-Path $RepoRoot 'bbtool_stderr.log'
    $proc = Start-Process -FilePath (Join-Path $RepoRoot 'bbtool-server.exe') -WorkingDirectory $RepoRoot `
                -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    Set-Content -Path (Join-Path $RepoRoot 'server.pid') -Value $proc.Id

    # 180s, not 30s: a cold first run does a nuclei template update (its
    # own internal timeout in main.go is 2 minutes by itself), a
    # webanalyze database fetch, and the first-ever MariaDB schema
    # creation, all before the port binds -- a slow network/disk can
    # legitimately take longer than 30s for that. Found live: an
    # earlier 90s wait here was SHORTER than nuclei's own 2-minute
    # update budget, so this step falsely reported failure on a normal
    # slow-connection run where the server was healthy and about to
    # come up fine.
    $tries = 0
    while (-not (Test-TcpPort -Port $Port) -and $tries -lt 180) { Start-Sleep -Seconds 1; $tries++ }
    if (Test-TcpPort -Port $Port) { return $true }

    if (Get-Process -Id $proc.Id -ErrorAction SilentlyContinue) {
        Write-Fail "    bbtool-server.exe (pid $($proc.Id)) is still running but hasn't bound port $Port after 180s."
        Write-Fail "    It may just need more time on a slow connection -- check manually: curl -I http://localhost:$Port"
    } else {
        Write-Fail "    bbtool-server.exe exited before binding port $Port."
    }
    Write-Fail "    Last lines of $stderr :"
    if (Test-Path $stderr) { Get-Content $stderr -Tail 20 | ForEach-Object { Write-Fail "      $_" } }
    return $false
}

Write-Host ""
Write-Banner "=========================================================="
Write-Banner " bbtool install complete -- server is RUNNING"
Write-Banner "=========================================================="
Write-Host ""
Write-Host "  >>> http://localhost:$Port <<<"
Write-Host ""
Write-Host "  Logs:   $RepoRoot\bbtool_stdout.log / bbtool_stderr.log"
Write-Host "  Stop:   Stop-Process -Id (Get-Content '$RepoRoot\server.pid')"
Write-Host "  Start again later: cd '$RepoRoot'; Start-Process .\bbtool-server.exe -WindowStyle Hidden"
Write-Host ""
if (Test-Path (Join-Path $RepoRoot 'bbtool.env.ps1')) {
    Write-Log "A pre-existing MySQL/MariaDB root password was configured above and saved to $RepoRoot\bbtool.env.ps1 (not committed to git)."
    Write-Log "Any future manual start needs it dot-sourced first: . .\bbtool.env.ps1 ; Start-Process .\bbtool-server.exe -WindowStyle Hidden"
    Write-Host ""
}
if ($script:MissingOptional.Count -gt 0) {
    Write-Warn2 "Everything core is installed and running. These optional steps didn't succeed (bbtool still works, just without that one feature):"
    foreach ($item in $script:MissingOptional) { Write-Warn2 "  - $item" }
    Write-Host ""
}
Write-Host "  Optional environment variables (set before starting bbtool-server to enable, none required):"
Write-Host "    BBTOOL_GOOGLE_API_KEY + BBTOOL_GOOGLE_CSE_ID       -- Google dorking"
Write-Host "    BBTOOL_NVD_API_KEY                                 -- higher CVE-lookup rate limit"
Write-Host "    BBTOOL_WPSCAN_API_TOKEN                            -- real CVE data in wpscan findings"
Write-Host "    BBTOOL_INTERACTSH_SERVER + BBTOOL_INTERACTSH_TOKEN -- self-hosted OOB server for nuclei"
Write-Host "    BBTOOL_VISIBLE_BROWSER=1                           -- run authcrawl browser headed, not headless"
Write-Host "    BBTOOL_PROXY                                       -- route requests through Burp/ZAP/mitmproxy"
Write-Host "    BBTOOL_DB                                          -- override the default MySQL DSN"
Write-Host "    BBTOOL_ADDR                                        -- listen address (default :9090)"
Write-Host "    BBTOOL_MAX_BROWSER_TABS                            -- cap on concurrent headless-browser tabs (low-RAM machines)"
Write-Host "    BBTOOL_OOB_DOMAIN + BBTOOL_OOB_PUBLIC_IP           -- native OOB listener (blind SSRF/RCE/log4shell confirm without Burp)"
Write-Host "      BBTOOL_OOB_DNS_ADDR / BBTOOL_OOB_HTTP_ADDR       --   its listen ports (default :53 / :80)"
Write-Host "      BBTOOL_OOB_LDAP_ADDR / BBTOOL_OOB_CLASS_HTTP_ADDR --   log4shell aggressive-exploit LDAP + class server"
Write-Host ""
Write-Host "  Live Browser: tick 'Live Browser' on the New Scan form to watch every request each check sends,"
Write-Host "  live, in the right-side pane of the scan page. Every request is stored in MySQL (table"
Write-Host "  live_requests, created automatically) so the whole scan stays browsable after it ends or a"
Write-Host "  restart -- it grows with scan size and is deleted together with the scan."
Write-Host ""
Write-Host "  Open a NEW PowerShell window to pick up the installed PATH changes (Go/Node/etc), or run: Update-SessionPath isn't persistent across windows -- just open a new one."
Write-Host ""
