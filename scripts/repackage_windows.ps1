[CmdletBinding()]
param([switch]$Launch)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
try {
    foreach ($File in @('backend-runtime\OcraBackend.exe', 'backend-runtime\OcraVault.exe', 'launcher-runtime\OcraLauncher.exe', 'node_modules\electron\dist\electron.exe')) {
        if (!(Test-Path (Join-Path $Root $File) -PathType Leaf)) { throw "Required build output is missing: $File. Run BUILD_AND_RUN.bat once." }
    }
    Push-Location $Root
    try {
        & node scripts/test_startup_diagnostics.mjs
        if ($LASTEXITCODE -ne 0) { throw 'The startup diagnostic regression test failed.' }
        & npm run verify:release
        if ($LASTEXITCODE -ne 0) { throw 'Release verification failed.' }
        & (Join-Path $PSScriptRoot 'package_windows.ps1')
        if ($Launch) { & (Join-Path $PSScriptRoot 'launch_windows.ps1') }
    } finally { Pop-Location }
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
}
