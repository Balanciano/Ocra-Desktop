$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$VsWhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$VsPath = & $VsWhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$VsPath) { throw 'Visual Studio C++ build tools are required to rebuild the launcher.' }
$DevCmd = Join-Path $VsPath 'Common7\Tools\VsDevCmd.bat'
$Environment = & $env:ComSpec /d /s /c "`"$DevCmd`" -arch=x64 -host_arch=x64 >nul && set"
if ($LASTEXITCODE -ne 0) { throw 'Visual Studio environment initialization failed.' }
foreach ($Line in $Environment) {
    if ($Line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process') }
}
$Source = Join-Path $Root 'backend\launcher'
$Output = Join-Path $Root 'build\launcher'
New-Item -ItemType Directory -Path $Output -Force | Out-Null
$Resource = Join-Path $Output 'OcraLauncher.res'
$Executable = Join-Path $Output 'OcraLauncher.exe'
Push-Location $Source
try {
    & rc.exe /nologo "/fo$Resource" 'OcraLauncher.rc'
    if ($LASTEXITCODE -ne 0) { throw 'Launcher resource compilation failed.' }
    & cl.exe /nologo /std:c++17 /EHsc /O2 /MT /W4 /guard:cf /utf-8 "/Fo$Output\" "/Fe$Executable" 'main.cpp' 'installCleanup.cpp' $Resource /link /SUBSYSTEM:WINDOWS /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /guard:cf shell32.lib user32.lib version.lib
    if ($LASTEXITCODE -ne 0) { throw 'Launcher compilation failed.' }
    Copy-Item -LiteralPath $Executable -Destination (Join-Path $Root 'launcher-runtime\OcraLauncher.exe') -Force
} finally { Pop-Location }
Write-Host 'Rebuilt launcher with the current desktop icon and version resources.'
