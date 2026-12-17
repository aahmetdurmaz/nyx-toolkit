# nyx stack (Windows): imajı derler, eski container'ları kaldırır, sonra
# nyx-seaweedfs + nyx-server + cloudflared container'larını podman ile başlatır.
# Kullanım: .\scripts\stack.ps1 [-NoBuild]
[CmdletBinding()]
param([switch]$NoBuild)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$podman = if ($env:PODMAN) { $env:PODMAN } else { "podman" }
$image = "localhost/nyx-server:latest"

if (-not (Get-Command $podman -ErrorAction SilentlyContinue)) {
    Write-Host "hata: podman bulunamadi" -ForegroundColor Red
    exit 1
}

# --- Cloudflare tunnel token: env > dosya > mevcut container -> .devtools\cloudflare.token
$devtools = Join-Path $root ".devtools"
New-Item -ItemType Directory -Force $devtools | Out-Null
$tokenFile = Join-Path $devtools "cloudflare.token"
if ($env:CLOUDFLARE_TUNNEL_TOKEN) {
    Set-Content -NoNewline -Encoding ascii $tokenFile $env:CLOUDFLARE_TUNNEL_TOKEN
} elseif (-not (Test-Path $tokenFile) -or (Get-Item $tokenFile).Length -eq 0) {
    try {
        $cmd = & $podman inspect cloudflared --format '{{json .Config.Cmd}}' 2>$null | ConvertFrom-Json
        $idx = [array]::IndexOf($cmd, "--token")
        if ($idx -ge 0) { Set-Content -NoNewline -Encoding ascii $tokenFile $cmd[$idx + 1] }
    } catch {}
}
$token = if (Test-Path $tokenFile) { (Get-Content -Raw $tokenFile).Trim() } else { "" }
if (-not $token) { Write-Host "uyari: cloudflared token bulunamadi (CLOUDFLARE_TUNNEL_TOKEN set et)" -ForegroundColor Yellow }

# --- 1) eski container'lari kaldir
foreach ($name in @("nyx-server", "cloudflared", "nyx-seaweedfs")) {
    $exists = & $podman ps -a --format '{{.Names}}' 2>$null | Where-Object { $_ -eq $name }
    if ($exists) {
        Write-Host "kaldiriliyor: $name"
        & $podman rm -f $name | Out-Null
    }
}

# --- 2) imaji derle
if (-not $NoBuild) {
    Write-Host "imaj derleniyor: $image (rust:1-bookworm, birkac dakika surebilir)"
    & $podman build -f (Join-Path $root "scripts\Containerfile.nyx-server") -t $image $root
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# --- 3) SeaweedFS (S3 transfer arka ucu)
if (-not (& $podman network ls --format '{{.Name}}' | Where-Object { $_ -eq "nyx-net" })) {
    & $podman network create nyx-net | Out-Null
}
if (-not (& $podman volume ls --format '{{.Name}}' | Where-Object { $_ -eq "nyx-seaweedfs-data" })) {
    & $podman volume create nyx-seaweedfs-data | Out-Null
}
$seaweedCfg = (Join-Path $devtools "seaweedfs").Replace("\", "/")
& $podman run -d --name nyx-seaweedfs --network nyx-net --network-alias nyx-seaweedfs --restart unless-stopped `
    -p 8080:8080 -p 8333:8333 -p 9333:9333 `
    -v nyx-seaweedfs-data:/data `
    -v "${seaweedCfg}:/etc/seaweedfs:ro" `
    docker.io/chrislusf/seaweedfs:latest `
    server -dir=/data -s3 -s3.port=8333 -s3.config=/etc/seaweedfs/s3.json | Out-Null

# --- 4) nyx-server (repo koku /work olarak bagli; db, anahtarlar, log host'ta kalir)
$rootMount = ($root.Replace("\", "/")) + ":/work:rw"
& $podman run -d --name nyx-server --network nyx-net --restart unless-stopped `
    -p 31337:31337 -p 31338:31338 -p 127.0.0.1:31339:31339 -p 31341:31341 `
    -p 127.0.0.1:31340:31340 `
    -v $rootMount `
    --entrypoint /usr/local/bin/nyx-server `
    $image --config /work/nyx.toml --admin-bind 0.0.0.0 --ui-bind 0.0.0.0 --s3-endpoint http://nyx-seaweedfs:8333 | Out-Null

# --- 5) cloudflared (host agi)
if ($token) {
    & $podman run -d --name cloudflared --restart unless-stopped --network host `
        docker.io/cloudflare/cloudflared:latest `
        tunnel --no-autoupdate run --token $token | Out-Null
}

Start-Sleep -Seconds 3
Write-Host ""
& $podman ps --filter name=nyx- --filter name=cloudflared --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
Write-Host ""
Write-Host "server logu:  $podman logs -f nyx-server"
Write-Host "TUI:          nyx-tui --server ws://127.0.0.1:31340"
