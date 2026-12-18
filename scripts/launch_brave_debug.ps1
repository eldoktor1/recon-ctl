# =============================================================================
# launch_brave_debug.ps1 — start the operator's Brave with DevTools remote
# debugging so the in-UI Co-Pilot can drive it over CDP (mcp__brave__* tools).
#
# Recent Chromium BLOCKS --remote-debugging-port on the DEFAULT profile, so this
# uses a DEDICATED --user-data-dir. Log into your bug-bounty platforms / targets
# in THIS window once; the profile persists across launches. This is your
# "authed testing" Brave, isolated from daily browsing.
#
# Hard line (mirrors CLAUDE.md): only ever drive in-scope + PAYING assets; the
# Co-Pilot's browser use is read-only/safe by default, 2 owned accounts for IDOR,
# never third-party IDs, confirm-then-stop. You supervise every turn.
#
# Usage:  powershell -ExecutionPolicy Bypass -File launch_brave_debug.ps1
#         (optional)  -Port 9222  -ProfileDir "C:\Users\you\brave-recon-debug"
# =============================================================================
param(
  [int]$Port = 9222,
  [string]$ProfileDir = "$env:USERPROFILE\brave-recon-debug",
  # Route this browser through Burp so signup / auth flows land in Proxy history and the site map.
  # Burp runs on Windows; WSL cannot reach 127.0.0.1:8080, which is exactly why signups are driven
  # from THIS side rather than from a WSL-side Selenium browser.
  [string]$Proxy = "http://127.0.0.1:8080",
  [switch]$NoProxy,
  # Open straight at a page (e.g. a signup form) instead of restoring the last session.
  [string]$Url = "",
  # The A/B swap co-pilot agent (tools/swap_agent.mjs) starts with this browser, hidden, once.
  # -NoSwapAgent skips it; -AgentOnly starts just the agent and leaves Brave alone.
  [switch]$NoSwapAgent,
  [switch]$AgentOnly
)

$ErrorActionPreference = 'Stop'

# Operator 2026-12-18: "a continuous system that I don't have to babysit". The agent waits for this
# browser and for recon-ui, reconnects after either restarts, and keeps sessions alive, so starting
# it here is the only step. One instance only; output goes to a log file, not a window.
function Start-SwapAgent {
  if ($NoSwapAgent) { return }
  $agent = "\\wsl.localhost\kali-linux\home\d0k\recon-ctl\tools\swap_agent.mjs"
  $node = (Get-Command node -ErrorAction SilentlyContinue).Source
  if (-not $node -or -not (Test-Path $agent)) {
    Write-Host "Swap agent not started: node or $agent not found." -ForegroundColor Yellow
    return
  }
  $running = Get-CimInstance Win32_Process -Filter "Name='node.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match 'swap_agent\.mjs' }
  if ($running) {
    Write-Host "Swap agent already running (pid $(@($running)[0].ProcessId))." -ForegroundColor Green
    return
  }
  $log = Join-Path $env:LOCALAPPDATA "recon-swap-agent.log"
  Start-Process -FilePath $node -ArgumentList @("`"$agent`"", "--log", "`"$log`"") -WindowStyle Hidden
  Write-Host "Swap agent started (log: $log)." -ForegroundColor Green
}

if ($AgentOnly) { Start-SwapAgent; exit 0 }

$brave = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\Application\brave.exe"
if (-not (Test-Path $brave)) {
  Write-Host "brave.exe not found at $brave" -ForegroundColor Red
  exit 1
}

# Already listening? Reuse it (never launch a second debug instance). With a -Url, open that page
# in the RUNNING instance instead of bailing, so a signup still lands in the proxied browser.
if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
  Write-Host "Debug-Brave already listening on 127.0.0.1:$Port - reusing it." -ForegroundColor Green
  if ($Url) {
    Start-Process -FilePath $brave -ArgumentList @("--user-data-dir=`"$ProfileDir`"", $Url)
    Write-Host "Opened $Url in the existing debug window." -ForegroundColor Cyan
  }
  Start-SwapAgent
  exit 0
}

New-Item -ItemType Directory -Force -Path $ProfileDir | Out-Null
Write-Host "Launching Brave  (debug :$Port  profile: $ProfileDir)" -ForegroundColor Cyan
Write-Host "-> Log into your platforms/targets in THIS window. The Co-Pilot can now drive it." -ForegroundColor Yellow

$braveArgs = @(
  "--remote-debugging-port=$Port",
  "--remote-debugging-address=127.0.0.1",
  "--user-data-dir=`"$ProfileDir`"",
  "--no-default-browser-check"
)
if (-not $NoProxy -and $Proxy) {
  # ignore-certificate-errors so Burp's MITM cert does not block the flow in this throwaway
  # profile. Scoped to THIS profile only — daily browsing is a different user-data-dir.
  $braveArgs += "--proxy-server=$Proxy"
  $braveArgs += "--ignore-certificate-errors"
  Write-Host "-> proxied through $Proxy (Burp will capture this window)" -ForegroundColor Cyan
}
if ($Url) { $braveArgs += $Url } else { $braveArgs += "--restore-last-session" }

Start-Process -FilePath $brave -ArgumentList $braveArgs

Start-Sleep -Seconds 2
if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
  Write-Host "OK - CDP up on 127.0.0.1:$Port. Co-Pilot browser tools go live on its next turn." -ForegroundColor Green
} else {
  Write-Host "Started, but port $Port not listening yet - give Brave a moment, then check." -ForegroundColor Yellow
}

Start-SwapAgent
