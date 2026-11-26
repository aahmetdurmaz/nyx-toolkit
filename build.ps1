[CmdletBinding()]
param(
    [switch]$Test
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$manifest = Join-Path $root "rust\Cargo.toml"
$out = Join-Path $root "rust\target\release"
$ui = Join-Path $root "rust\crates\c2-server\ui"

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Host "error: cargo not found (install it with rustup)." -ForegroundColor Red
    exit 1
}

function Get-Sha256([string]$Path) {
    (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash
}

$assets = @(
    @{ Name = "xterm.js";  Url = "https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js";  Sha256 = "1F991AC3B4B283EBF96E60AE23A00A52765DD3A2E46FA6FDDA9F1AAB032F7495" },
    @{ Name = "xterm.css"; Url = "https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css"; Sha256 = "BA8E6985669488981CCF40C0CEFE3ABA80722CB6C92DE7AD628B0BD717FAF2B6" }
)

foreach ($asset in $assets) {
    $path = Join-Path $ui $asset.Name
    $ok = $false
    if (Test-Path -LiteralPath $path) {
        $ok = ((Get-Sha256 $path) -ieq $asset.Sha256)
    }
    if (-not $ok) {
        Write-Host "==> downloading $($asset.Name) (xterm 5.5.0)"
        Invoke-WebRequest -UseBasicParsing -Uri $asset.Url -OutFile $path
        if ((Get-Sha256 $path) -ine $asset.Sha256) {
            Write-Host "error: $($asset.Name) checksum mismatch." -ForegroundColor Red
            exit 1
        }
    }
}

Write-Host "==> cargo build --release"
& cargo build --release --manifest-path $manifest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($Test) {
    Write-Host "==> cargo test --workspace"
    & cargo test --workspace --manifest-path $manifest
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host ""
Write-Host "binaries:"
Write-Host "  $out\c2-server.exe"
Write-Host "  $out\c2-agent.exe"
Write-Host "  $out\c2-admin.exe"
Write-Host ""
Write-Host "running:"
Write-Host "  $out\c2-server.exe --config c2.toml"
Write-Host "    UI (loopback only): http://127.0.0.1:8082/api/ui"
Write-Host "    remotely: ssh -L 8082:127.0.0.1:8082 <user>@<server>"
Write-Host "  $out\c2-agent.exe --gateway <server-ip>:8081 --enroll <token> --server-pubkey <hex> [--id <name>]"
Write-Host ""
Write-Host "Windows fileless (in memory, no disk):"
Write-Host "  powershell -ExecutionPolicy Bypass -File rust\tools\winmap\build.ps1"
Write-Host "  `$env:MAP='-'; `$env:C2_FILELESS='1'; ... c2-winmap.exe < c2-agent.exe"