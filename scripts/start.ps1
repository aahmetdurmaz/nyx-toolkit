[CmdletBinding()]
param(
    [switch]$NoBuild,
    [string]$Machine = "podman-machine-default"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$podman = if ($env:PODMAN) { $env:PODMAN } else { "podman" }

if (-not (Get-Command $podman -ErrorAction SilentlyContinue)) {
    Write-Host "hata: podman bulunamadi" -ForegroundColor Red
    exit 1
}

& $podman info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "podman makinesi baslatiliyor: $Machine"
    & $podman machine start $Machine *> $null
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        & $podman info *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) {
        Write-Host "hata: podman makinesine baglanilamadi" -ForegroundColor Red
        exit 1
    }
}

$stackArgs = @()
if ($NoBuild) { $stackArgs += "-NoBuild" }
& (Join-Path $root "scripts\stack.ps1") @stackArgs
