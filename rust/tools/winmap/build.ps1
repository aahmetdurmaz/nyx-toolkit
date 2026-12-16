
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vcvars = $null
if (Test-Path $vswhere) {
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($vs) {
        $candidate = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
        if (Test-Path $candidate) { $vcvars = $candidate }
    }
}
if (-not $vcvars) {
    $vcvars = (Get-ChildItem 'C:\Program Files\Microsoft Visual Studio' -Recurse -Filter vcvars64.bat -ErrorAction SilentlyContinue |
        Where-Object FullName -Like '*VC\Auxiliary\Build\vcvars64.bat' | Select-Object -First 1).FullName
}
if (-not $vcvars) { throw 'vcvars64.bat not found; install the MSVC C++ workload' }
Push-Location $here
cmd.exe /c "call `"$vcvars`" >nul && cl /nologo /O1 loader.c /link /SUBSYSTEM:CONSOLE /OUT:nyx-winmap.exe"
$code = $LASTEXITCODE
Pop-Location
exit $code