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
Write-Host "  $out\nyx-server.exe"
Write-Host "  $out\nyx-agent.exe"
Write-Host "  $out\nyx-admin.exe"
Write-Host "  $out\nyx-tui.exe"
Write-Host "  $out\nyx-view.exe"
Write-Host ""
Write-Host "calistirma:"
Write-Host "  $out\nyx-server.exe --config nyx.toml   (ornek: nyx.example.toml)"
Write-Host "    yonetim (TUI): nyx-tui.exe --server ws://127.0.0.1:31340"
Write-Host "    API (sadece loopback): http://127.0.0.1:31339/api/health"
Write-Host "    podman stack: .\scripts\stack.ps1"
Write-Host "  $out\nyx-agent.exe --gateway <server-ip>:8081 --enroll <token> --server-pubkey <hex> [--id <ad>]"
Write-Host ""
Write-Host "Windows fileless (bellekten, diske yazmadan):"
Write-Host "  powershell -ExecutionPolicy Bypass -File rust\tools\winmap\build.ps1"
Write-Host "  `$env:MAP='-'; `$env:NYX_FILELESS='1'; ... nyx-winmap.exe < nyx-agent.exe"
Write-Host ""
Write-Host "dokuman: README.md, docs\kullanim.md, docs\winmap.md"
