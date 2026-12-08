[CmdletBinding()]
param(
    [ValidateRange(0, 64)]
    [int]$VcpkgJobs = 0,
    [ValidateRange(0, 64)]
    [int]$BuildJobs = 0,
    [ValidateRange(1, 12)]
    [int]$VcpkgNetworkRetries = 6,
    [switch]$SkipNpmInstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
& (Join-Path $PSScriptRoot 'doctor_windows.ps1')

function Invoke-Native {
    param([Parameter(Mandatory = $true)][string]$FilePath, [Parameter(Mandatory = $true)][string[]]$Arguments)
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$FilePath failed with exit code $LASTEXITCODE" }
}

function Ensure-PackagingAssets {
    param([Parameter(Mandatory = $true)][string]$ProjectRoot, [Parameter(Mandatory = $true)][string]$BackendSource)
    $CanonicalIco = Join-Path $BackendSource "launcher\OcraLauncher.ico"
    $CanonicalPng = Join-Path $ProjectRoot "ui\public\logo.png"
    if (!(Test-Path $CanonicalIco -PathType Leaf)) { throw "Canonical Windows icon is missing: $CanonicalIco" }
    if (!(Test-Path $CanonicalPng -PathType Leaf)) { throw "Canonical application logo is missing: $CanonicalPng" }
    $BuildAssets = Join-Path $ProjectRoot "build"
    New-Item -ItemType Directory -Force -Path $BuildAssets | Out-Null
    Copy-Item $CanonicalIco -Destination (Join-Path $BuildAssets "icon.ico") -Force
    Copy-Item $CanonicalPng -Destination (Join-Path $BuildAssets "icon.png") -Force
}

function Get-CMakeGenerator {
    $CapabilitiesText = (& cmake -E capabilities) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw "cmake -E capabilities failed with exit code $LASTEXITCODE" }
    $Capabilities = $CapabilitiesText | ConvertFrom-Json
    $GeneratorNames = @($Capabilities.generators | ForEach-Object { $_.name })
    foreach ($Candidate in @("Visual Studio 18 2026", "Visual Studio 17 2022")) {
        if ($GeneratorNames -contains $Candidate) { return $Candidate }
    }
    if (($GeneratorNames -contains "Ninja") -and (Get-Command ninja -ErrorAction SilentlyContinue)) { return "Ninja" }
    throw "No supported CMake generator was found. Install the Visual Studio Desktop development with C++ workload."
}

function Resolve-BuiltExecutable {
    param([Parameter(Mandatory = $true)][string]$Name)
    foreach ($Candidate in @((Join-Path $BackendBuild "Release\$Name"), (Join-Path $BackendBuild $Name))) {
        if (Test-Path $Candidate) { return $Candidate }
    }
    throw "$Name was not produced"
}

function Resolve-ShortWorkspaceRoot {
    param([Parameter(Mandatory = $true)][string]$ProjectRoot)
    $Drive = [System.IO.Path]::GetPathRoot($ProjectRoot)
    $Preferred = Join-Path $Drive "OcraBuild"
    try {
        New-Item -ItemType Directory -Force -Path $Preferred | Out-Null
        $Probe = Join-Path $Preferred ("write-test-" + [Guid]::NewGuid().ToString("N"))
        [System.IO.File]::WriteAllText($Probe, "ok")
        Remove-Item $Probe -Force
        return $Preferred
    } catch {
        $Fallback = Join-Path $env:LOCALAPPDATA "OcraBuild"
        New-Item -ItemType Directory -Force -Path $Fallback | Out-Null
        return $Fallback
    }
}

function Get-VcpkgFailureText {
    param([Parameter(Mandatory = $true)][string]$VcpkgRoot, [Parameter(Mandatory = $true)][string]$BackendBuild)
    $Chunks = New-Object System.Collections.Generic.List[string]
    $ManifestLog = Join-Path $BackendBuild "vcpkg-manifest-install.log"
    if (Test-Path $ManifestLog) {
        $ManifestText = Get-Content $ManifestLog -Raw -ErrorAction SilentlyContinue
        if ($ManifestText) { $Chunks.Add($ManifestText) }
    }
    $BuildTrees = Join-Path $VcpkgRoot "buildtrees"
    if (Test-Path $BuildTrees) {
        $Logs = @(Get-ChildItem $BuildTrees -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*-out.log" -or $_.Name -like "*-err.log" } | Sort-Object LastWriteTime -Descending | Select-Object -First 8)
        foreach ($Log in $Logs) {
            $Text = Get-Content $Log.FullName -Raw -ErrorAction SilentlyContinue
            if ($Text) { $Chunks.Add("`r`n===== $($Log.FullName) =====`r`n$Text") }
        }
    }
    return ($Chunks -join "`r`n")
}

function Test-VcpkgNetworkFailure {
    param([Parameter(Mandatory = $true)][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    return $Text -match '(?i)(could not resolve host|could not resolve hostname|curl operation failed|download failed|failed to download|failed to connect|connection timed out|operation timed out|connection reset|temporary failure in name resolution|network is unreachable|schannel.*failed|tls.*handshake.*failed|http response code said error|recv failure|send failure)'
}

function Write-VcpkgFailureDiagnostics {
    param([Parameter(Mandatory = $true)][string]$VcpkgRoot, [Parameter(Mandatory = $true)][string]$BackendBuild, [Parameter(Mandatory = $true)][string]$ProjectRoot)
    $Text = Get-VcpkgFailureText $VcpkgRoot $BackendBuild
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    $Output = Join-Path $ProjectRoot "LAST_VCPKG_FAILURE.log"
    [System.IO.File]::WriteAllText($Output, $Text, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ""
    Write-Host "Vcpkg failure details copied to: $Output"
    Write-Host "----- LAST 160 LINES -----"
    Get-Content $Output -Tail 160 -ErrorAction SilentlyContinue
    Write-Host "----- END VCPKG FAILURE -----"
}

function Get-ReusableDependencyRoot {
    param([Parameter(Mandatory = $true)][string]$ShortRoot, [Parameter(Mandatory = $true)][string]$PinnedBaseline)
    $DepsRoot = Join-Path $ShortRoot "deps"
    return (Join-Path $DepsRoot $PinnedBaseline.Substring(0, 12))
}

function Invoke-CMakeConfigureWithNetworkRetry {
    param(
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$VcpkgRoot,
        [Parameter(Mandatory = $true)][string]$BackendBuild,
        [Parameter(Mandatory = $true)][int]$MaxAttempts
    )
    for ($Attempt = 1; $Attempt -le $MaxAttempts; $Attempt++) {
        try {
            Invoke-Native "cmake" $Arguments
            return
        } catch {
            $FailureText = Get-VcpkgFailureText $VcpkgRoot $BackendBuild
            $IsNetworkFailure = Test-VcpkgNetworkFailure $FailureText
            if (!$IsNetworkFailure -or $Attempt -ge $MaxAttempts) { throw }
            $Delay = [math]::Min(10 * $Attempt, 60)
            Write-Warning "vcpkg hit a download/network failure. Retrying configure attempt $($Attempt + 1) of $MaxAttempts after $Delay seconds. Completed packages remain cached."
            Start-Sleep -Seconds $Delay
        }
    }
    throw "CMake configure did not complete"
}
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BackendSource = Join-Path $Root "backend"
$BackendRuntime = Join-Path $Root "backend-runtime"
$LauncherRuntime = Join-Path $Root "launcher-runtime"
$Triplet = "x64-windows-release"
$TripletDir = Join-Path $Root "triplets"
$ShortRoot = Resolve-ShortWorkspaceRoot $Root
$PinnedBaseline = "e99d87dcf02926bfd629560e11e156329d5720c1"
$DependencyRoot = Get-ReusableDependencyRoot $ShortRoot $PinnedBaseline
$RootHasher = [Security.Cryptography.SHA256]::Create()
try { $RootHash = ([BitConverter]::ToString($RootHasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($Root)))).Replace('-', '').Substring(0, 12) } finally { $RootHasher.Dispose() }

# CMake build trees are generator-specific. Keep VS 2022, VS 2026, and Ninja
# outputs in separate roots so launching the update from a different Developer
# Command Prompt cannot reuse an incompatible CMakeCache.txt.
$Generator = Get-CMakeGenerator
$GeneratorKey = (($Generator -replace '[^A-Za-z0-9]+', '-').Trim('-')).ToLowerInvariant()
$BuildRoot = Join-Path $ShortRoot ("build\ocra100-" + $RootHash + "-" + $GeneratorKey)
$Vcpkg = Join-Path $DependencyRoot "vcpkg"
$InstalledRoot = Join-Path $DependencyRoot "installed"
$BackendBuild = Join-Path $BuildRoot "backend"

Ensure-PackagingAssets -ProjectRoot $Root -BackendSource $BackendSource

$RequiredSourceInputs = @(
    (Join-Path $BackendSource "launcher\OcraLauncher.rc"),
    (Join-Path $BackendSource "launcher\OcraLauncher.ico"),
    (Join-Path $Root "build\icon.ico"),
    (Join-Path $Root "build\icon.png")
)
foreach ($RequiredSourceInput in $RequiredSourceInputs) {
    if (!(Test-Path $RequiredSourceInput -PathType Leaf)) { throw "Required source asset is missing: $RequiredSourceInput" }
}

$NpmRegistry = "https://registry.npmjs.org/"
$PreviousNpmRegistry = $env:npm_config_registry
$PreviousReplaceRegistryHost = $env:npm_config_replace_registry_host
$env:npm_config_registry = $NpmRegistry
$env:npm_config_replace_registry_host = "never"

Push-Location $Root
try {
    if (!$SkipNpmInstall) { Invoke-Native "npm.cmd" @("ci", "--registry=$NpmRegistry", "--replace-registry-host=never", "--no-audit", "--no-fund", "--fetch-retries=5", "--fetch-retry-mintimeout=10000", "--fetch-retry-maxtimeout=120000", "--fetch-timeout=300000") }
    Invoke-Native "npm.cmd" @("run", "check")
    Invoke-Native "npm.cmd" @("run", "build:ui")
} finally {
    if ($null -eq $PreviousNpmRegistry) { Remove-Item Env:npm_config_registry -ErrorAction SilentlyContinue } else { $env:npm_config_registry = $PreviousNpmRegistry }
    if ($null -eq $PreviousReplaceRegistryHost) { Remove-Item Env:npm_config_replace_registry_host -ErrorAction SilentlyContinue } else { $env:npm_config_replace_registry_host = $PreviousReplaceRegistryHost }
    Pop-Location
}

if ($VcpkgJobs -eq 0) {
    try { $MemoryGb = [math]::Floor((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB) } catch { $MemoryGb = 16 }
    $VcpkgJobs = if ($MemoryGb -lt 24) { 2 } elseif ($MemoryGb -lt 48) { 4 } else { 6 }
}
if ($BuildJobs -eq 0) { $BuildJobs = [math]::Min([math]::Max([Environment]::ProcessorCount - 1, 1), 8) }

$env:VCPKG_MAX_CONCURRENCY = $VcpkgJobs.ToString()
$env:VCPKG_DISABLE_METRICS = "1"
$env:VCPKG_ROOT = $Vcpkg
$env:VCPKG_DOWNLOADS = Join-Path $DependencyRoot "downloads"

New-Item -ItemType Directory -Force -Path $DependencyRoot,$BuildRoot,$env:VCPKG_DOWNLOADS | Out-Null
if ((Test-Path $Vcpkg) -and !(Test-Path (Join-Path $Vcpkg ".git"))) { Remove-Item $Vcpkg -Recurse -Force }
if (!(Test-Path $Vcpkg)) { Invoke-Native "git" @("clone", "https://github.com/microsoft/vcpkg.git", $Vcpkg) }
Invoke-Native "git" @("-C", $Vcpkg, "checkout", "--force", $PinnedBaseline)

$VcpkgExe = Join-Path $Vcpkg "vcpkg.exe"
if (!(Test-Path $VcpkgExe)) { Invoke-Native (Join-Path $Vcpkg "bootstrap-vcpkg.bat") @("-disableMetrics") }

$Baseline = (& git -C $Vcpkg rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $Baseline -ne $PinnedBaseline) { throw "Unable to select the pinned project vcpkg baseline $PinnedBaseline" }
$VcpkgConfigurationPath = Join-Path $BackendSource "vcpkg-configuration.json"
$VcpkgConfiguration = [ordered]@{ "default-registry" = [ordered]@{ "kind" = "builtin"; "baseline" = $Baseline } }
$VcpkgConfigurationJson = $VcpkgConfiguration | ConvertTo-Json -Depth 8
[System.IO.File]::WriteAllText($VcpkgConfigurationPath, $VcpkgConfigurationJson + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))

New-Item -ItemType Directory -Force -Path $BackendBuild,$InstalledRoot | Out-Null

$IsMultiConfig = $Generator -like "Visual Studio*"
$Toolchain = Join-Path $Vcpkg "scripts\buildsystems\vcpkg.cmake"
$ConfigureArgs = @("-S", $BackendSource, "-B", $BackendBuild, "-G", $Generator)
if ($IsMultiConfig) { $ConfigureArgs += @("-A", "x64") } else { $ConfigureArgs += @("-DCMAKE_BUILD_TYPE=Release") }
$ConfigureArgs += @("-DCMAKE_TOOLCHAIN_FILE=$Toolchain", "-DVCPKG_TARGET_TRIPLET=$Triplet", "-DVCPKG_OVERLAY_TRIPLETS=$TripletDir", "-DVCPKG_INSTALLED_DIR=$InstalledRoot", "-DBUILD_TESTING=ON")
Write-Host "Using CMake generator: $Generator"
Write-Host "Using short build root: $BuildRoot"
Write-Host "Using dependency workspace: $DependencyRoot"
Write-Host "Using vcpkg download cache: $env:VCPKG_DOWNLOADS"
Write-Host "Using short vcpkg root: $Vcpkg"
Write-Host "Using pinned vcpkg baseline: $Baseline"
try {
    Invoke-CMakeConfigureWithNetworkRetry $ConfigureArgs $Vcpkg $BackendBuild $VcpkgNetworkRetries
} catch {
    Write-VcpkgFailureDiagnostics $Vcpkg $BackendBuild $Root
    throw
}

$BuildArgs = @("--build", $BackendBuild, "--parallel", $BuildJobs.ToString())
if ($IsMultiConfig) { $BuildArgs += @("--config", "Release") }
Invoke-Native "cmake" $BuildArgs

$CTestArgs = @("--test-dir", $BackendBuild, "--output-on-failure")
if ($IsMultiConfig) { $CTestArgs += @("-C", "Release") }
Invoke-Native "ctest" $CTestArgs

$BackendExe = Resolve-BuiltExecutable "OcraBackend.exe"
$VaultExe = Resolve-BuiltExecutable "OcraVault.exe"
$LauncherExe = Resolve-BuiltExecutable "OcraLauncher.exe"
if (Test-Path $BackendRuntime) { Remove-Item $BackendRuntime -Recurse -Force }
if (Test-Path $LauncherRuntime) { Remove-Item $LauncherRuntime -Recurse -Force }
New-Item -ItemType Directory -Force -Path $BackendRuntime,$LauncherRuntime | Out-Null
Copy-Item $BackendExe $BackendRuntime
Copy-Item $VaultExe $BackendRuntime
Copy-Item $LauncherExe $LauncherRuntime
$InstalledBin = Join-Path $InstalledRoot "$Triplet\bin"
if (Test-Path $InstalledBin) { Get-ChildItem $InstalledBin -Filter "*.dll" -File | Copy-Item -Destination $BackendRuntime -Force }
$LicenseRoot = Join-Path $BackendRuntime 'licenses'
New-Item -ItemType Directory -Force -Path $LicenseRoot | Out-Null
$InstalledShare = Join-Path $InstalledRoot "$Triplet\share"
if (Test-Path $InstalledShare) {
    Get-ChildItem $InstalledShare -Directory | ForEach-Object {
        $Copyright = Join-Path $_.FullName 'copyright'
        if (Test-Path $Copyright) { Copy-Item $Copyright (Join-Path $LicenseRoot ($_.Name + '.txt')) -Force }
    }
}

$RuntimeCandidates = @()
if ($env:VCToolsRedistDir) {
    $RedistX64 = Join-Path $env:VCToolsRedistDir 'x64'
    if (Test-Path $RedistX64) { Get-ChildItem $RedistX64 -Directory -Filter 'Microsoft.VC*.CRT' | ForEach-Object { $RuntimeCandidates += $_.FullName } }
}
$VsWhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $VsWhere) {
    $VsInstall = & $VsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Redist.14.Latest -property installationPath
    if ($VsInstall) {
        $RedistRoot = Join-Path $VsInstall "VC\Redist\MSVC"
        if (Test-Path $RedistRoot) {
            Get-ChildItem $RedistRoot -Directory | Sort-Object Name -Descending | ForEach-Object {
                $RedistX64 = Join-Path $_.FullName 'x64'
                if (Test-Path $RedistX64) { Get-ChildItem $RedistX64 -Directory -Filter 'Microsoft.VC*.CRT' | ForEach-Object { $RuntimeCandidates += $_.FullName } }
            }
        }
    }
}
$RuntimeDir = $RuntimeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($RuntimeDir) { Get-ChildItem $RuntimeDir -Filter "*.dll" -File | Copy-Item -Destination $BackendRuntime -Force }
foreach ($RuntimeDll in @('msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll')) {
    if (!(Test-Path (Join-Path $BackendRuntime $RuntimeDll))) { throw "The portable runtime is missing $RuntimeDll. Install the Visual Studio C++ redistributable build component and build again." }
}

Push-Location $Root
try { Invoke-Native "npm.cmd" @("run", "dist:win") } finally { Pop-Location }

$ReleaseDir = Join-Path $Root "release"
$CurrentPackageManifest = Join-Path $ReleaseDir "current-windows-package.json"
if (!(Test-Path $CurrentPackageManifest -PathType Leaf)) { throw "The Ocra packager did not publish the current package manifest" }
$PublishedPackage = Get-Content $CurrentPackageManifest -Raw | ConvertFrom-Json
$SourcePackage = Get-Content (Join-Path $Root 'package.json') -Raw | ConvertFrom-Json
if ([string]$PublishedPackage.version -ne [string]$SourcePackage.version) { throw 'The release manifest version does not match the source package.' }
$PublishedArtifactName = [string]$PublishedPackage.artifact
if (!$PublishedArtifactName -or [System.IO.Path]::IsPathRooted($PublishedArtifactName) -or $PublishedArtifactName -match '[\\/]') { throw "The current package manifest contains an invalid artifact name" }
$ArtifactPath = Join-Path $ReleaseDir $PublishedArtifactName
if (!(Test-Path $ArtifactPath -PathType Leaf)) { throw "The Ocra packager did not create the published Windows ZIP: $ArtifactPath" }
$PackagedRuntimeDirectory = Join-Path $ReleaseDir ([string]$PublishedPackage.unpackedDirectory)
if (!(Test-Path -LiteralPath (Join-Path $PackagedRuntimeDirectory 'OcraRuntime.exe') -PathType Leaf)) { throw 'Packaged OcraRuntime.exe is missing before the startup smoke test' }
Push-Location $Root
try { Invoke-Native 'node.exe' @('scripts/test_packaged_startup.mjs', $PackagedRuntimeDirectory) } finally { Pop-Location }
Write-Host "Build complete: $ArtifactPath"
Write-Host "Native CTest build directory: $BackendBuild"
