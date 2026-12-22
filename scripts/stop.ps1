[CmdletBinding()]
param(
    [switch]$Machine,
    [string]$MachineName = "podman-machine-default"
)

$ErrorActionPreference = "SilentlyContinue"
$podman = if ($env:PODMAN) { $env:PODMAN } else { "podman" }

if (-not (Get-Command $podman -ErrorAction SilentlyContinue)) {
    Write-Host "hata: podman bulunamadi" -ForegroundColor Red
    exit 1
}

& $podman info *> $null
if ($LASTEXITCODE -eq 0) {
    foreach ($name in @("cloudflared", "nyx-server", "nyx-seaweedfs")) {
        & $podman container exists $name *> $null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "durduruluyor: $name"
            & $podman stop -t 10 $name *> $null
            & $podman rm -f $name *> $null
        }
    }
    & $podman ps --filter name=nyx- --filter name=cloudflared --format 'table {{.Names}}\t{{.Status}}'
} else {
    Write-Host "podman calismiyor"
}

if ($Machine) {
    Write-Host "podman makinesi durduruluyor: $MachineName"
    & $podman machine stop $MachineName *> $null
}
