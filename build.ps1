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
Write-Host "ikili:"
Write-Host "  $out\c2.exe"
Write-Host ""
Write-Host "calistirma:"
Write-Host "  $out\c2.exe server --token <token> --admin-keys <authorized_keys>"
Write-Host "  $out\c2.exe agent --gateway <server-ip>:8081 --token <token> --id <ad>"
Write-Host "  $out\c2.exe admin --server ws://<server-ip>:8080 --identity <id_ed25519>"
