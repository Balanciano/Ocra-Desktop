Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Missing = New-Object System.Collections.Generic.List[string]
if (![Environment]::Is64BitOperatingSystem) { throw 'Ocra requires 64-bit Windows.' }
foreach ($Tool in @('node', 'npm.cmd', 'git', 'cmake', 'ctest')) {
    if (!(Get-Command $Tool -ErrorAction SilentlyContinue)) { $Missing.Add($Tool) }
}
if ($Missing.Count -gt 0) { throw ('Install these build tools and open a new terminal: ' + ($Missing -join ', ') + '. See README.md.') }
$NodeVersion = [version]((& node -p 'process.versions.node').Trim())
if ($LASTEXITCODE -ne 0 -or $NodeVersion -lt [version]'22.12.0') { throw 'Install Node.js 22.12 or later.' }
$NodeArch = (& node -p 'process.arch').Trim()
if ($NodeArch -ne 'x64') { throw 'Install the x64 version of Node.js for this Windows build.' }
$CMakeText = (& cmake --version) -join ' '
if ($LASTEXITCODE -ne 0 -or $CMakeText -notmatch 'cmake version (\d+\.\d+\.\d+)' -or [version]$Matches[1] -lt [version]'3.24.0') { throw 'Install CMake 3.24 or later.' }
$VsWhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (!(Test-Path $VsWhere)) { throw 'Install Visual Studio with the Desktop development with C++ workload.' }
$Vs = & $VsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$Vs) { throw 'Install the Visual Studio Desktop development with C++ workload and Windows SDK.' }
Write-Host 'Ocra build tools are available.' -ForegroundColor Green
