[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
& node (Join-Path $PSScriptRoot 'release_fingerprint.mjs')
if ($LASTEXITCODE -ne 0) { throw 'Release verification is missing or stale. Run npm run verify:release.' }
$PackageJsonPath = Join-Path $Root "package.json"
$Package = Get-Content $PackageJsonPath -Raw | ConvertFrom-Json
$Version = [string]$Package.version
$VersionTag = $Version.Replace('.', '')
$RunId = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$ElectronDist = Join-Path $Root "node_modules\electron\dist"
$UiDist = Join-Path $Root "dist-ui"
$BackendRuntime = Join-Path $Root "backend-runtime"
$LauncherRuntime = Join-Path $Root "launcher-runtime"
$ReleaseDir = Join-Path $Root "release"
$AppOutName = "win-v$VersionTag-$RunId"
$AppOut = Join-Path $ReleaseDir $AppOutName
$ResourcesDir = Join-Path $AppOut "resources"
$AppDir = Join-Path $ResourcesDir "app"
$BackendOut = Join-Path $ResourcesDir "backend"
$ArtifactName = "Ocra-Windows-x64-$Version-$RunId.zip"
$Artifact = Join-Path $ReleaseDir $ArtifactName
$CurrentPackageManifest = Join-Path $ReleaseDir "current-windows-package.json"
$RuntimeNodeModules = @("openpgp", "ws", "socks-proxy-agent", "agent-base", "debug", "ms", "socks", "ip-address", "smart-buffer")

$RequiredPaths = @(
    (Join-Path $ElectronDist "electron.exe"),
    (Join-Path $ElectronDist "resources\default_app.asar"),
    (Join-Path $UiDist "index.html"),
    (Join-Path $BackendRuntime "OcraBackend.exe"),
    (Join-Path $BackendRuntime "OcraVault.exe"),
    (Join-Path $LauncherRuntime "OcraLauncher.exe"),
    (Join-Path $Root "electron\main.mjs"),
    (Join-Path $Root "electron\preload.cjs"),
    (Join-Path $Root "build\startup.html"),
    (Join-Path $Root "build\icon.ico"),
    (Join-Path $Root "build\icon.png"),
    (Join-Path $Root "relay\mediaRelayServer.mjs")
)
foreach ($ModuleName in $RuntimeNodeModules) {
    $RequiredPaths += (Join-Path $Root "node_modules\$ModuleName\package.json")
}
foreach ($RequiredPath in $RequiredPaths) {
    if (!(Test-Path $RequiredPath)) { throw "Required packaging input was not found: $RequiredPath" }
}

New-Item -ItemType Directory -Force -Path $ReleaseDir | Out-Null
if (Test-Path $AppOut) { throw "Fresh packaging output unexpectedly already exists: $AppOut" }
New-Item -ItemType Directory -Path $AppOut | Out-Null

try {
    Copy-Item (Join-Path $ElectronDist "*") -Destination $AppOut -Recurse -Force

    $ElectronExe = Join-Path $AppOut "electron.exe"
    $RuntimeExe = Join-Path $AppOut "OcraRuntime.exe"
    $ProductExe = Join-Path $AppOut "Ocra.exe"
    Rename-Item $ElectronExe "OcraRuntime.exe"
    Copy-Item (Join-Path $LauncherRuntime "OcraLauncher.exe") -Destination $ProductExe -Force

    $DefaultApp = Join-Path $ResourcesDir "default_app.asar"
    if (Test-Path $DefaultApp) { Remove-Item $DefaultApp -Force }

    New-Item -ItemType Directory -Force -Path $AppDir | Out-Null
    New-Item -ItemType Directory -Force -Path $BackendOut | Out-Null
    Copy-Item (Join-Path $Root "electron") -Destination $AppDir -Recurse -Force
    Copy-Item (Join-Path $Root "relay") -Destination $AppDir -Recurse -Force
    Copy-Item $UiDist -Destination $AppDir -Recurse -Force
    $AssetsOut = Join-Path $AppDir 'build'
    New-Item -ItemType Directory -Force -Path $AssetsOut | Out-Null
    foreach ($Asset in @('icon.ico', 'icon.png', 'startup.html')) { Copy-Item (Join-Path $Root ('build\' + $Asset)) -Destination $AssetsOut -Force }
    $RuntimePackage = [ordered]@{ name = $Package.name; version = $Package.version; type = 'module'; main = 'electron/main.mjs'; productName = 'Ocra' }
    [IO.File]::WriteAllText((Join-Path $AppDir 'package.json'), ($RuntimePackage | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    $RuntimeModulesOut = Join-Path $AppDir "node_modules"
    New-Item -ItemType Directory -Force -Path $RuntimeModulesOut | Out-Null
    foreach ($ModuleName in $RuntimeNodeModules) {
        Copy-Item (Join-Path $Root "node_modules\$ModuleName") -Destination $RuntimeModulesOut -Recurse -Force
    }
    Copy-Item (Join-Path $BackendRuntime "*") -Destination $BackendOut -Recurse -Force
    Copy-Item (Join-Path $Root 'LICENSE') -Destination (Join-Path $AppOut 'LICENSE-Ocra.txt') -Force
    Copy-Item (Join-Path $Root 'THIRD_PARTY_NOTICES.md') -Destination $AppOut -Force
    Copy-Item (Join-Path $Root 'LOCAL_API.md') -Destination $AppOut -Force
    Copy-Item (Join-Path $Root 'ACCESSIBILITY.md') -Destination $AppOut -Force
    Copy-Item (Join-Path $Root 'test-results\redesign\accessibility.json') -Destination (Join-Path $AppOut 'accessibility-results.json') -Force
    Copy-Item (Join-Path $Root 'sdk') -Destination $AppOut -Recurse -Force
    $ReadinessReport = Join-Path $Root 'test-results\release-readiness\report.json'
    if (Test-Path $ReadinessReport -PathType Leaf) { Copy-Item $ReadinessReport -Destination (Join-Path $AppOut 'release-readiness.json') -Force }

    $VersionFile = Join-Path $AppOut "Ocra-version.txt"
    Set-Content -Path $VersionFile -Value $Version -Encoding ASCII
    & node (Join-Path $PSScriptRoot 'test_packaged_startup.mjs') $AppOut
    if ($LASTEXITCODE -ne 0) { throw 'The packaged Ocra startup test failed. The release was not published.' }

    $ZipEpoch = [DateTime]::SpecifyKind([DateTime]'1980-01-02', [DateTimeKind]::Utc)
    Get-ChildItem -LiteralPath $AppOut -Recurse -File | Where-Object { $_.LastWriteTimeUtc -lt $ZipEpoch } | ForEach-Object { $_.LastWriteTimeUtc = $ZipEpoch }
    Compress-Archive -Path (Join-Path $AppOut "*") -DestinationPath $Artifact -CompressionLevel Optimal
    if (!(Test-Path $Artifact)) { throw "Windows ZIP was not produced" }

    $Manifest = [ordered]@{
        version = $Version
        createdAt = [DateTime]::UtcNow.ToString('o')
        unpackedDirectory = $AppOutName
        artifact = $ArtifactName
    }
    $ManifestTemp = "$CurrentPackageManifest.tmp-$RunId"
    $ManifestJson = $Manifest | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($ManifestTemp, $ManifestJson + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item $ManifestTemp $CurrentPackageManifest -Force
} catch {
    try { if (Test-Path $Artifact) { Remove-Item $Artifact -Force -ErrorAction SilentlyContinue } } catch {}
    Write-Warning "The failed package was retained for inspection: $AppOut"
    Write-Warning "Startup report: $(Join-Path $ReleaseDir 'diagnostics\LAST_STARTUP_FAILURE.txt')"
    throw
}

Write-Host "Packaged unsigned Windows ZIP without code-signing tools: $Artifact"
Write-Host "Lock-safe unpacked runtime: $AppOut"
Write-Host "Current package manifest: $CurrentPackageManifest"
