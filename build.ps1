# Tek komutla build: .\build.ps1 [-Test]
[CmdletBinding()]
param(
    [switch]$Test
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$manifest = Join-Path $root "rust\Cargo.toml"
$out = Join-Path $root "rust\target\release"

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Host "hata: cargo bulunamadi (rustup ile kurun)." -ForegroundColor Red
    exit 1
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
Write-Host "ikililer:"
Write-Host "  $out\c2-server.exe"
Write-Host "  $out\c2-agent.exe"
Write-Host "  $out\c2-admin.exe"
Write-Host ""
Write-Host "calistirma:"
Write-Host "  $out\c2-server.exe --config c2.toml   (ornek: c2.example.toml)"
Write-Host "    UI (sadece loopback): http://127.0.0.1:8082/api/ui"
Write-Host "    uzaktan: ssh -L 8082:127.0.0.1:8082 <kullanici>@<sunucu>"
Write-Host "  $out\c2-agent.exe --gateway <server-ip>:8081 --enroll <token> --server-pubkey <hex> [--id <ad>]"
Write-Host ""
Write-Host "Windows fileless (bellekten, diske yazmadan):"
Write-Host "  powershell -ExecutionPolicy Bypass -File rust\tools\winmap\build.ps1"
Write-Host "  `$env:MAP='-'; `$env:C2_FILELESS='1'; ... c2-winmap.exe < c2-agent.exe"
Write-Host ""
Write-Host "dokuman: README.md, docs\kullanim.md, docs\winmap.md"
