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
Write-Host "  $out\c2-server.exe --token <token> --admin-keys <authorized_keys> --ui-token <ui> --enroll-token <enroll>"
Write-Host "    enrollment token: c2-admin> enroll   (veya --enroll-token ile acilista)"
Write-Host "    web ui (sadece loopback): http://127.0.0.1:8082/api/ui"
Write-Host "    uzaktan: ssh -L 8082:127.0.0.1:8082 <kullanici>@<sunucu>"
Write-Host "  $out\c2-agent.exe --gateway <server-ip>:8081 --token <token> --enroll <enroll-token> --server-pubkey <server noise public key> [--id <ad>]"
Write-Host "  $out\c2-admin.exe --server ws://<server-ip>:8080 --identity <id_ed25519>"
