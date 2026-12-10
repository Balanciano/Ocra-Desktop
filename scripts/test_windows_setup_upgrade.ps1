param(
    [Parameter(Mandatory)][string]$Compiler,
    [Parameter(Mandatory)][string]$LegacyPackage
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$Compiler = (Resolve-Path -LiteralPath $Compiler).Path
$LegacyPackage = (Resolve-Path -LiteralPath $LegacyPackage).Path
$run = 'setup-upgrade-' + [Guid]::NewGuid().ToString('N')
$workspace = Join-Path $repo "test-results\release-readiness\$run"
$install = Join-Path $workspace 'Ocra'
$payload = Join-Path $workspace 'payload'
$legacy = Join-Path $install 'app-00000001'
$locked = Join-Path $install 'app-00000002'
$withLink = Join-Path $install 'app-00000003'
$withUserFile = Join-Path $install 'app-00000004'
$unrelated = Join-Path $install 'app-00000005'
New-Item -ItemType Directory -Path $payload, $unrelated -Force | Out-Null

function New-LegacyBundle([string]$Directory) {
    $app = Join-Path $Directory 'resources\app'
    New-Item -ItemType Directory -Path $app -Force | Out-Null
    Copy-Item -LiteralPath "$LegacyPackage\Ocra.exe" -Destination $Directory
    Set-Content -LiteralPath "$Directory\OcraRuntime.exe" -Value 'legacy runtime'
    Set-Content -LiteralPath "$Directory\Ocra-version.txt" -Value 'legacy version'
    Set-Content -LiteralPath "$app\package.json" -Value '{"name":"ocra"}'
}

function Invoke-Setup([string]$Setup, [string]$Destination = '') {
    $arguments = @('/S')
    if ($Destination) { $arguments += "/D=$Destination" }
    (Start-Process -FilePath $Setup -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru).ExitCode
}

function Wait-Removed([string]$Path) {
    $deadline = (Get-Date).AddSeconds(15)
    while ((Test-Path -LiteralPath $Path) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 100 }
    if (Test-Path -LiteralPath $Path) { throw "Expected setup to remove $Path" }
}

foreach ($old in @($legacy, $locked, $withLink, $withUserFile)) { New-LegacyBundle $old }
$outside = Join-Path $workspace 'outside'
New-Item -ItemType Directory -Path $outside | Out-Null
Set-Content -LiteralPath "$outside\sentinel.txt" -Value 'keep'
Set-Content -LiteralPath "$withUserFile\personal.txt" -Value 'keep'
New-Item -ItemType Junction -Path "$withLink\resources\app\outside" -Target $outside | Out-Null

$setup = Join-Path $workspace 'Ocra-Setup.exe'
$launcher = Join-Path $repo 'launcher-runtime\OcraLauncher.exe'
$version = (Get-Item -LiteralPath $launcher).VersionInfo.ProductVersion
Copy-Item -LiteralPath $launcher -Destination "$payload\Ocra.exe"
Set-Content -LiteralPath "$payload\OcraRuntime.exe" -Value 'replacement runtime'
& $Compiler /V2 "/DOUTPUT_EXE=$setup" "/DPACKAGE_DIR=$payload" "/DOCRA_ICON=$repo\build\icon.ico" "/DOCRA_VERSION=$version" "/DOCRA_DEFAULT_DIR=$install" "/DOCRA_REGISTRY_KEY=Software\OcraTests\$run" "/DOCRA_LINK_COMMAND_KEY=Software\OcraTests\$run\legacy" "$repo\build\package_windows_exe.nsi"
if ($LASTEXITCODE -ne 0) { throw 'Setup fixture compilation failed.' }
if ((Invoke-Setup $setup $legacy) -eq 0) { throw 'An explicit retired directory should be rejected.' }

$download = "Ocra-Setup-Windows-x64-$version-00000000-0000-0000-0000-000000000001.exe"
Copy-Item -LiteralPath $setup -Destination "$legacy\$download"
$lock = [IO.File]::Open("$locked\OcraRuntime.exe", 'Open', 'ReadWrite', 'None')
try {
    if ((Invoke-Setup "$legacy\$download") -ne 0) { throw 'Legacy in-app setup failed.' }
    Wait-Removed $legacy
    if (!(Test-Path -LiteralPath "$locked\Ocra.exe")) { throw 'Setup removed a busy bundle.' }
} finally { $lock.Dispose() }

if ((Get-Item -LiteralPath "$install\Ocra.exe").VersionInfo.ProductVersion -ne $version) { throw 'Setup did not migrate into Ocra.' }
if (!(Test-Path -LiteralPath "$withLink\Ocra.exe") -or !(Test-Path -LiteralPath "$outside\sentinel.txt")) { throw 'Setup traversed a junction.' }
if (!(Test-Path -LiteralPath "$withUserFile\personal.txt") -or !(Test-Path -LiteralPath $unrelated)) { throw 'Setup removed an unrecognized folder.' }

Copy-Item -LiteralPath $setup -Destination "$install\$download"
if ((Invoke-Setup "$install\$download") -ne 0) { throw 'Repeat update failed.' }
Wait-Removed $locked
Wait-Removed "$install\$download"
$programs = @(Get-ChildItem -LiteralPath $install -Directory)
if ($programs.Count -ne 3) { throw 'Repeat setup created a second app folder.' }
Write-Host 'Windows setup passed legacy migration, in-place repeat update, verified download cleanup, and preservation of busy, unrelated, and reparse-point folders.'
