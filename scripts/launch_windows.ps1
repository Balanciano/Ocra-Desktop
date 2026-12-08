[CmdletBinding()]
param([switch]$Rebuild)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$ManifestPath = Join-Path $Root 'release\current-windows-package.json'
try {
    if ($Rebuild -or !(Test-Path $ManifestPath)) {
        & (Join-Path $PSScriptRoot 'build_windows.ps1')
    }
    $Manifest = Get-Content $ManifestPath -Raw | ConvertFrom-Json
    $Folder = [string]$Manifest.unpackedDirectory
    if (!$Folder) { throw 'The release manifest has no directory.' }
    $ReleaseRoot = [IO.Path]::GetFullPath((Join-Path $Root 'release')) + [IO.Path]::DirectorySeparatorChar
    $ResolvedFolder = [IO.Path]::GetFullPath((Join-Path $ReleaseRoot $Folder))
    if (!$ResolvedFolder.StartsWith($ReleaseRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'The release directory is outside this Ocra package.' }
    $Executable = Join-Path $ResolvedFolder 'Ocra.exe'
    if (!(Test-Path $Executable -PathType Leaf)) { throw 'Ocra.exe is missing. Run BUILD_AND_RUN.bat.' }
    Start-Process -FilePath $Executable -WorkingDirectory $ResolvedFolder
} catch {
    Write-Host ('Ocra could not launch: ' + $_.Exception.Message) -ForegroundColor Red
    exit 1
}
