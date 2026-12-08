[CmdletBinding()]
param(
    [switch]$Quick,
    [switch]$NoTor,
    [switch]$Source,
    [ValidateRange(1024, 62000)]
    [int]$BasePort = 24000,
    [ValidateSet('paused','direct-off','direct-balanced','direct-maximum','direct-constant','direct-high-privacy','tor-off','tor-balanced','tor-maximum','tor-constant','tor-high-privacy')]
    [string[]]$InputScenarios,
    [ValidateRange(5, 60)]
    [int]$ScenarioTimeoutMinutes = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Read-JsonFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    return Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Stop-TestProcess {
    param($Process)
    if ($null -eq $Process) { return }
    try {
        if (!$Process.HasExited) {
            Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
            $Process.WaitForExit(5000) | Out-Null
        }
    } catch {}
}

function Resolve-CurrentRuntime {
    param([Parameter(Mandatory = $true)][string]$Root)
    $Package = Read-JsonFile (Join-Path $Root 'package.json')
    $ManifestPath = Join-Path $Root 'release\current-windows-package.json'
    $NeedsPackage = $true
    if (Test-Path $ManifestPath -PathType Leaf) {
        try {
            $Manifest = Read-JsonFile $ManifestPath
            $Candidate = Join-Path (Join-Path $Root 'release') ([string]$Manifest.unpackedDirectory)
            $Runtime = Join-Path $Candidate 'OcraRuntime.exe'
            if ([string]$Manifest.version -eq [string]$Package.version -and (Test-Path $Runtime -PathType Leaf)) {
                $NeedsPackage = $false
                return [pscustomobject]@{ Version = [string]$Package.version; Directory = $Candidate; Runtime = $Runtime }
            }
        } catch {}
    }
    if ($NeedsPackage) {
        $Backend = Join-Path $Root 'backend-runtime\OcraBackend.exe'
        $Vault = Join-Path $Root 'backend-runtime\OcraVault.exe'
        $Launcher = Join-Path $Root 'launcher-runtime\OcraLauncher.exe'
        $Electron = Join-Path $Root 'node_modules\electron\dist\electron.exe'
        if ((Test-Path $Backend -PathType Leaf) -and (Test-Path $Vault -PathType Leaf) -and (Test-Path $Launcher -PathType Leaf) -and (Test-Path $Electron -PathType Leaf)) {
            & (Join-Path $Root 'scripts\repackage_windows.ps1')
        } else {
            & (Join-Path $Root 'scripts\build_windows.ps1')
        }
        if ($LASTEXITCODE -ne 0) { throw 'Ocra could not prepare the packaged runtime for the client matrix.' }
    }
    $Manifest = Read-JsonFile $ManifestPath
    if ([string]$Manifest.version -ne [string]$Package.version) { throw "The packaged runtime version $($Manifest.version) does not match source version $($Package.version)." }
    $Directory = Join-Path (Join-Path $Root 'release') ([string]$Manifest.unpackedDirectory)
    $Runtime = Join-Path $Directory 'OcraRuntime.exe'
    if (!(Test-Path $Runtime -PathType Leaf)) { throw "OcraRuntime.exe is missing from $Directory" }
    return [pscustomobject]@{ Version = [string]$Package.version; Directory = $Directory; Runtime = $Runtime }
}

function Wait-ScenarioResult {
    param(
        [Parameter(Mandatory = $true)][string]$SummaryPath,
        [Parameter(Mandatory = $true)][string]$SharedDirectory,
        [Parameter(Mandatory = $true)][int]$TimeoutMinutes,
        [Parameter(Mandatory = $true)]$ProcessA,
        [Parameter(Mandatory = $true)]$ProcessB
    )
    $Deadline = [DateTime]::UtcNow.AddMinutes($TimeoutMinutes)
    while ([DateTime]::UtcNow -lt $Deadline) {
        if (Test-Path $SummaryPath -PathType Leaf) { return Read-JsonFile $SummaryPath }
        foreach ($Label in @('A','B')) {
            $StartupFailure = Join-Path (Split-Path -Parent $SharedDirectory) "$Label\ocra-startup-failure.json"
            if (Test-Path $StartupFailure -PathType Leaf) {
                $Boot = Read-JsonFile $StartupFailure
                throw "Client $Label startup failed at $($Boot.stage): $($Boot.message)"
            }
        }
        $ReportA = Join-Path $SharedDirectory 'report-A.json'
        $ReportB = Join-Path $SharedDirectory 'report-B.json'
        $DoneA = Join-Path $SharedDirectory 'done-A.json'
        $DoneB = Join-Path $SharedDirectory 'done-B.json'
        if ((Test-Path $DoneA -PathType Leaf) -and (Test-Path $DoneB -PathType Leaf)) {
            $A = if (Test-Path $ReportA -PathType Leaf) { Read-JsonFile $ReportA } else { $null }
            $B = if (Test-Path $ReportB -PathType Leaf) { Read-JsonFile $ReportB } else { $null }
            $MessageA = if ($null -ne $A -and $A.criticalFailure) { [string]$A.criticalFailure } else { 'no terminal summary from client A' }
            $MessageB = if ($null -ne $B -and $B.criticalFailure) { [string]$B.criticalFailure } else { 'no terminal summary from client B' }
            throw "Both clients finished but summary.json was not published. A: $MessageA B: $MessageB"
        }
        if ($ProcessA.HasExited -and !(Test-Path $DoneA -PathType Leaf)) { throw "Client A exited with code $($ProcessA.ExitCode) before publishing its result." }
        if ($ProcessB.HasExited -and !(Test-Path $DoneB -PathType Leaf)) { throw "Client B exited with code $($ProcessB.ExitCode) before publishing its result." }
        Start-Sleep -Milliseconds 500
    }
    $AState = if (Test-Path (Join-Path $SharedDirectory 'report-A.json') -PathType Leaf) { Read-JsonFile (Join-Path $SharedDirectory 'report-A.json') } else { $null }
    $BState = if (Test-Path (Join-Path $SharedDirectory 'report-B.json') -PathType Leaf) { Read-JsonFile (Join-Path $SharedDirectory 'report-B.json') } else { $null }
    $AStep = if ($null -ne $AState) { [string]$AState.currentStep } else { 'not reported' }
    $BStep = if ($null -ne $BState) { [string]$BState.currentStep } else { 'not reported' }
    throw "Scenario timed out after $TimeoutMinutes minutes. Client A: $AStep. Client B: $BStep."
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$RuntimeInfo = if ($Source) { [pscustomobject]@{ Version = (Read-JsonFile (Join-Path $Root 'package.json')).version; Directory = $Root; Runtime = Join-Path $Root 'node_modules\electron\dist\electron.exe' } } else { Resolve-CurrentRuntime $Root }
$AllScenarios = @(
    'paused',
    'direct-off',
    'direct-balanced',
    'direct-maximum',
    'direct-constant',
    'direct-high-privacy',
    'tor-off',
    'tor-balanced',
    'tor-maximum',
    'tor-constant',
    'tor-high-privacy'
)
$Scenarios = if ($Quick) { @('paused', 'direct-balanced', 'tor-balanced') } else { $AllScenarios }
if ($InputScenarios -and $InputScenarios.Count -gt 0) { $Scenarios = @($InputScenarios) }
if ($NoTor) { $Scenarios = @($Scenarios | Where-Object { $_ -notlike 'tor-*' }) }
if ($Scenarios.Count -eq 0) { throw 'The selected matrix contains no scenarios.' }

$RunId = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
$RunRoot = Join-Path $Root (Join-Path 'test-results\client-matrix' $RunId)
New-Item -ItemType Directory -Force -Path $RunRoot | Out-Null
$MatrixRows = @()
$MatrixDetails = @()

Write-Host "Ocra $($RuntimeInfo.Version) two-client connectivity matrix"
Write-Host "Runtime: $($RuntimeInfo.Runtime)"
Write-Host "Results: $RunRoot"
Write-Host "Scenarios: $($Scenarios -join ', ')"

for ($Index = 0; $Index -lt $Scenarios.Count; $Index++) {
    $Scenario = [string]$Scenarios[$Index]
    $ScenarioRoot = Join-Path $RunRoot $Scenario
    $RootA = Join-Path $ScenarioRoot 'A'
    $RootB = Join-Path $ScenarioRoot 'B'
    $Shared = Join-Path $ScenarioRoot 'automated-client-exercise'
    New-Item -ItemType Directory -Force -Path $RootA,$RootB,$Shared | Out-Null
    $BaseA = $BasePort + ($Index * 120)
    $BaseB = $BaseA + 40
    if ($BaseB + 8 -gt 64000) { throw "Port allocation exceeded the supported test range for $Scenario." }
    $ArgsA = @("--gpq-test-root=$RootA", '--gpq-test-label=A', "--gpq-test-base-port=$BaseA", '--gpq-test-exercise', '--gpq-test-autoclose', "--gpq-test-scenario=$Scenario")
    $ArgsB = @("--gpq-test-root=$RootB", '--gpq-test-label=B', "--gpq-test-base-port=$BaseB", '--gpq-test-exercise', '--gpq-test-autoclose', "--gpq-test-scenario=$Scenario")
    if ($Source) { $ArgsA = @('.') + $ArgsA; $ArgsB = @('.') + $ArgsB }
    $ProcessA = $null
    $ProcessB = $null
    $StartedAt = [DateTime]::UtcNow
    $Passed = $false
    $Failure = ''
    $Summary = $null
    Write-Host ""
    Write-Host "[$($Index + 1)/$($Scenarios.Count)] $Scenario" -ForegroundColor Cyan
    try {
        $ProcessA = Start-Process -FilePath $RuntimeInfo.Runtime -ArgumentList $ArgsA -WorkingDirectory $RuntimeInfo.Directory -WindowStyle Hidden -PassThru
        Start-Sleep -Milliseconds 350
        $ProcessB = Start-Process -FilePath $RuntimeInfo.Runtime -ArgumentList $ArgsB -WorkingDirectory $RuntimeInfo.Directory -WindowStyle Hidden -PassThru
        $SummaryPath = Join-Path $Shared 'summary.json'
        $Summary = Wait-ScenarioResult -SummaryPath $SummaryPath -SharedDirectory $Shared -TimeoutMinutes $ScenarioTimeoutMinutes -ProcessA $ProcessA -ProcessB $ProcessB
        $Passed = [bool]$Summary.passed
        if (!$Passed) {
            $FailureParts = @()
            if ($Summary.clients.A.criticalFailure) { $FailureParts += "A: $($Summary.clients.A.criticalFailure)" }
            if ($Summary.clients.B.criticalFailure) { $FailureParts += "B: $($Summary.clients.B.criticalFailure)" }
            $Failure = if ($FailureParts.Count) { $FailureParts -join ' | ' } else { 'Scenario reported FAIL without a critical failure message.' }
        }
    } catch {
        $Failure = $_.Exception.Message
    } finally {
        Stop-TestProcess $ProcessA
        Stop-TestProcess $ProcessB
    }
    $FinishedAt = [DateTime]::UtcNow
    $DurationSeconds = [math]::Round(($FinishedAt - $StartedAt).TotalSeconds, 2)
    $Transport = if ($Scenario -eq 'paused') { 'paused' } elseif ($Scenario -like 'tor-*') { 'tor-onion-tcp' } else { 'direct-webrtc' }
    $Camouflage = if ($Scenario -eq 'paused') { 'off' } else { ($Scenario -replace '^(direct|tor)-', '') }
    $PassedSteps = if ($null -ne $Summary) { [int]$Summary.totals.passed } else { 0 }
    $TotalSteps = if ($null -ne $Summary) { [int]$Summary.totals.steps } else { 0 }
    $Row = [pscustomobject]@{
        Scenario = $Scenario
        Result = if ($Passed) { 'PASS' } else { 'FAIL' }
        Transport = $Transport
        Camouflage = $Camouflage
        StepsPassed = $PassedSteps
        TotalSteps = $TotalSteps
        DurationSeconds = $DurationSeconds
        Failure = $Failure
        Report = Join-Path $Shared 'SUMMARY.md'
    }
    $MatrixRows += $Row
    $MatrixDetails += [pscustomobject]@{
        scenario = $Scenario
        passed = $Passed
        transport = $Transport
        camouflage = $Camouflage
        durationSeconds = $DurationSeconds
        failure = $Failure
        summary = $Summary
        sharedDirectory = $Shared
    }
    if ($Passed) { Write-Host "PASS $Scenario ($PassedSteps/$TotalSteps steps)" -ForegroundColor Green } else { Write-Host "FAIL ${Scenario}: $Failure" -ForegroundColor Red }
}

$OverallPassed = @($MatrixRows | Where-Object { $_.Result -ne 'PASS' }).Count -eq 0
$JsonPath = Join-Path $RunRoot 'MATRIX_SUMMARY.json'
$CsvPath = Join-Path $RunRoot 'MATRIX_SUMMARY.csv'
$MarkdownPath = Join-Path $RunRoot 'MATRIX_SUMMARY.md'
$Json = [ordered]@{
    version = 1
    ocraVersion = $RuntimeInfo.Version
    generatedAt = [DateTime]::UtcNow.ToString('o')
    quick = [bool]$Quick
    noTor = [bool]$NoTor
    passed = $OverallPassed
    scenarios = $MatrixDetails
}
[System.IO.File]::WriteAllText($JsonPath, (($Json | ConvertTo-Json -Depth 20) + [Environment]::NewLine), (New-Object System.Text.UTF8Encoding($false)))
$MatrixRows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
$Markdown = @()
$Markdown += '# Ocra Client Connectivity Matrix'
$Markdown += ''
$Markdown += "Overall: **$(if ($OverallPassed) { 'PASS' } else { 'FAIL' })**"
$Markdown += "Ocra version: $($RuntimeInfo.Version)"
$Markdown += "Generated: $([DateTime]::UtcNow.ToString('o'))"
$Markdown += ''
$Markdown += '| Scenario | Result | Transport | Camouflage | Steps | Seconds |'
$Markdown += '|---|---:|---|---|---:|---:|'
foreach ($Row in $MatrixRows) { $Markdown += "| $($Row.Scenario) | $($Row.Result) | $($Row.Transport) | $($Row.Camouflage) | $($Row.StepsPassed)/$($Row.TotalSteps) | $($Row.DurationSeconds) |" }
$Markdown += ''
$Markdown += 'A positive scenario passes only after two isolated packaged clients establish the requested secure transport, authenticate the peer identity, verify the safety state, exchange encrypted chat in both directions, complete cryptographically verified file transfer, exercise reverse transfer pause/resume, reject a transfer, exchange call signaling and media keys, exercise key rotation where available, disconnect, and return to paused networking. Direct scenarios also exercise permission-scoped Local Link. The paused scenario passes only when the application blocks creation of a peer connection.'
$Markdown += ''
foreach ($Row in $MatrixRows | Where-Object { $_.Result -ne 'PASS' }) { $Markdown += "- **$($Row.Scenario)**: $($Row.Failure)" }
[System.IO.File]::WriteAllText($MarkdownPath, (($Markdown -join [Environment]::NewLine) + [Environment]::NewLine), (New-Object System.Text.UTF8Encoding($false)))

Write-Host ""
$MatrixRows | Format-Table Scenario,Result,Transport,Camouflage,StepsPassed,TotalSteps,DurationSeconds -AutoSize
Write-Host "JSON: $JsonPath"
Write-Host "CSV: $CsvPath"
Write-Host "Markdown: $MarkdownPath"
if (!$OverallPassed) { exit 1 }
exit 0
