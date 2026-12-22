param(
    [string]$Server = $env:NYX_SERVER,
    [string]$Token = $env:NYX_TOKEN,
    [string]$Id = $env:NYX_ID,
    [string]$Transport = "poll",
    [string]$Dl = "https://dl.ahmetdurmaz.com",
    [switch]$AutoEnroll,
    [switch]$Uninstall,
    [switch]$NoStart
)

$ErrorActionPreference = "Stop"
if (-not $Id -or $Id.Trim() -eq "") { $Id = $env:COMPUTERNAME }
$Service = "NyxAgent"
$Dir = Join-Path $env:ProgramData "Nyx"
$Exe = Join-Path $Dir "nyx-agent.exe"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Run as Administrator"
    exit 1
}

if ($Uninstall) {
    try { Stop-ScheduledTask -TaskName $Service -ErrorAction Stop } catch {}
    Get-Process -Name "nyx-agent" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    try { Unregister-ScheduledTask -TaskName $Service -Confirm:$false -ErrorAction Stop } catch {}
    if (Test-Path $Dir) { Remove-Item -Recurse -Force $Dir }
    Write-Host "nyx-agent removed"
    exit 0
}

if (-not $Server -or (-not $Token -and -not $AutoEnroll)) {
    Write-Host "usage:"
    Write-Host '  $env:NYX_SERVER="https://c2.ahmetdurmaz.com"; $env:NYX_TOKEN="<fleet-token>"; irm https://dl.ahmetdurmaz.com/install.ps1 | iex'
    Write-Host '  or: powershell -ExecutionPolicy Bypass -File install.ps1 -Server https://c2.ahmetdurmaz.com -Token <fleet-token> [-Id <name>] [-Transport poll] [-Uninstall]'
    Write-Host '  or: -AutoEnroll instead of -Token (token derived from machine-id + hostname + mac, needs auto_enroll=true on the server)'
    exit 2
}

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
Write-Host "downloading nyx-agent..."
$url = "$($Dl.TrimEnd('/'))/win.exe"
Invoke-WebRequest -Uri $url -OutFile $Exe -UseBasicParsing
Unblock-File -LiteralPath $Exe

$argList = @(
    "--server", $Server,
    "--transport", $Transport,
    "--id", $Id,
    "--state", (Join-Path $Dir "agent.state"),
    "--key", (Join-Path $Dir "agent.key")
)
if ($AutoEnroll) { $argList += "--auto-enroll" } else { $argList += @("--token", $Token) }

$action = New-ScheduledTaskAction -Execute $Exe -Argument ($argList -join ' ') -WorkingDirectory $Dir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 0) -Hidden

Register-ScheduledTask -TaskName $Service -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

if (-not $NoStart) {
    Start-ScheduledTask -TaskName $Service
    Start-Sleep -Seconds 2
    Get-ScheduledTask -TaskName $Service | Format-Table TaskName, State -AutoSize
}
Write-Host "nyx-agent installed: id=$Id transport=$Transport server=$Server"
