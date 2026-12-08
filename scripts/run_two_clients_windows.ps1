param(
    [switch]$Reset
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ManifestPath = Join-Path $Root 'release\current-windows-package.json'
if (!(Test-Path -LiteralPath $ManifestPath)) { throw 'No packaged Ocra runtime was found. Run UPDATE_AND_RUN_TWO_CLIENTS.bat or UPDATE_AND_RUN.bat first.' }
$Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
$RuntimeDir = Join-Path (Join-Path $Root 'release') $Manifest.unpackedDirectory
$Runtime = Join-Path $RuntimeDir 'OcraRuntime.exe'
if (!(Test-Path -LiteralPath $Runtime)) { throw "OcraRuntime.exe was not found at $Runtime" }

$ClientRoot = 'D:\OcraClients'
$A = Join-Path $ClientRoot 'ClientA'
$B = Join-Path $ClientRoot 'ClientB'
$C = Join-Path $ClientRoot 'WitnessC'
$D = Join-Path $ClientRoot 'WitnessD'
$WitnessExchange = Join-Path $ClientRoot '_OcraWitnessExchange'

function Get-ProcessSnapshot {
    @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
}

function Get-DescendantIds([object[]]$Processes, [int[]]$RootIds) {
    $children = @{}
    foreach ($p in $Processes) {
        $parent = [int]$p.ParentProcessId
        if (!$children.ContainsKey($parent)) { $children[$parent] = New-Object System.Collections.Generic.List[int] }
        $children[$parent].Add([int]$p.ProcessId)
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[int]'
    $queue = New-Object 'System.Collections.Generic.Queue[int]'
    foreach ($id in $RootIds) { if ($seen.Add($id)) { $queue.Enqueue($id) } }
    while ($queue.Count -gt 0) {
        $id = $queue.Dequeue()
        if (!$children.ContainsKey($id)) { continue }
        foreach ($child in $children[$id]) { if ($seen.Add($child)) { $queue.Enqueue($child) } }
    }
    @($seen)
}

function Stop-TestClientTrees {
    $processes = Get-ProcessSnapshot
    $roots = @($processes | Where-Object {
        $_.Name -eq 'OcraRuntime.exe' -and
        ($_.CommandLine -like '*--gpq-test-root=D:\OcraClients\ClientA*' -or $_.CommandLine -like '*--gpq-test-root=D:\OcraClients\ClientB*' -or $_.CommandLine -like '*--gpq-test-root=D:\OcraClients\WitnessC*' -or $_.CommandLine -like '*--gpq-test-root=D:\OcraClients\WitnessD*')
    } | ForEach-Object { [int]$_.ProcessId })
    if ($roots.Count -eq 0) { return }
    $ids = @(Get-DescendantIds $processes $roots | Sort-Object -Descending)
    foreach ($id in $ids) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    $deadline = (Get-Date).AddSeconds(12)
    do {
        $remaining = @(Get-Process -Id $ids -ErrorAction SilentlyContinue)
        if ($remaining.Count -eq 0) { return }
        Start-Sleep -Milliseconds 200
    } while ((Get-Date) -lt $deadline)
    throw ('Timed out waiting for Ocra sandbox process trees to stop. Remaining PIDs: ' + (($remaining | ForEach-Object Id) -join ', '))
}

function Quarantine-SandboxProfile([string]$Path, [string]$Label) {
    if (!(Test-Path -LiteralPath $Path)) { return $null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmssfff'
    $backup = "$Path.reset-backup-$stamp"
    try {
        Move-Item -LiteralPath $Path -Destination $backup -ErrorAction Stop
    } catch {
        throw "Could not atomically reset sandbox $Label. Nothing was intentionally deleted. Close any remaining Ocra windows/processes and retry. Locked profile: $Path. $($_.Exception.Message)"
    }
    if (Test-Path -LiteralPath $Path) { throw "Sandbox $Label reset was not atomic; the original path still exists: $Path" }
    return $backup
}

Stop-TestClientTrees

if ($Reset) {
    New-Item -ItemType Directory -Force -Path $ClientRoot | Out-Null
    $backupA = Quarantine-SandboxProfile $A 'A'
    Start-Sleep -Milliseconds 100
    $backupB = Quarantine-SandboxProfile $B 'B'
    Start-Sleep -Milliseconds 100
    $backupC = Quarantine-SandboxProfile $C 'Witness C'
    Start-Sleep -Milliseconds 100
    $backupD = Quarantine-SandboxProfile $D 'Witness D'
    Remove-Item -LiteralPath $WitnessExchange -Recurse -Force -ErrorAction SilentlyContinue
    if ($backupA) { Write-Host "Client A old profile preserved at: $backupA" }
    if ($backupB) { Write-Host "Client B old profile preserved at: $backupB" }
    if ($backupC) { Write-Host "Witness C old profile preserved at: $backupC" }
    if ($backupD) { Write-Host "Witness D old profile preserved at: $backupD" }
}

New-Item -ItemType Directory -Force -Path $A,$B,$C,$D | Out-Null
$ReadyDir = Join-Path $WitnessExchange 'ready'
New-Item -ItemType Directory -Force -Path $ReadyDir | Out-Null
Remove-Item -LiteralPath (Join-Path $ReadyDir 'C.json') -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $ReadyDir 'D.json') -Force -ErrorAction SilentlyContinue
$ArgsC = @("--gpq-test-root=$C", '--gpq-test-label=C', '--gpq-test-base-port=24200', '--gpq-test-witness-agent', '--enable-logging=file', "--log-file=$(Join-Path $C 'electron.log')")
$ArgsD = @("--gpq-test-root=$D", '--gpq-test-label=D', '--gpq-test-base-port=24300', '--gpq-test-witness-agent', '--enable-logging=file', "--log-file=$(Join-Path $D 'electron.log')")
$ProcessC = Start-Process -FilePath $Runtime -WorkingDirectory $RuntimeDir -ArgumentList $ArgsC -PassThru
$ProcessD = Start-Process -FilePath $Runtime -WorkingDirectory $RuntimeDir -ArgumentList $ArgsD -PassThru
$ReadyC = Join-Path $WitnessExchange 'ready\C.json'
$ReadyD = Join-Path $WitnessExchange 'ready\D.json'
$deadline = (Get-Date).AddSeconds(20)
do {
    if ($ProcessC.HasExited) { throw "Witness C exited during startup with code $($ProcessC.ExitCode). See $C\electron.log" }
    if ($ProcessD.HasExited) { throw "Witness D exited during startup with code $($ProcessD.ExitCode). See $D\electron.log" }
    if ((Test-Path -LiteralPath $ReadyC) -and (Test-Path -LiteralPath $ReadyD)) { break }
    Start-Sleep -Milliseconds 200
} while ((Get-Date) -lt $deadline)
if (!(Test-Path -LiteralPath $ReadyC) -or !(Test-Path -LiteralPath $ReadyD)) { throw 'The isolated transparency witness pool did not become ready within 20 seconds.' }
Write-Host "Witness C PID: $($ProcessC.Id)  root: $C"
Write-Host "Witness D PID: $($ProcessD.Id)  root: $D"

$ArgsA = @("--gpq-test-root=$A", '--gpq-test-label=A', '--gpq-test-base-port=24000', '--gpq-startup-report', '--enable-logging=file', "--log-file=$(Join-Path $A 'electron.log')")
$ArgsB = @("--gpq-test-root=$B", '--gpq-test-label=B', '--gpq-test-base-port=24100', '--gpq-startup-report', '--enable-logging=file', "--log-file=$(Join-Path $B 'electron.log')")
$ProcessA = Start-Process -FilePath $Runtime -WorkingDirectory $RuntimeDir -ArgumentList $ArgsA -PassThru
Start-Sleep -Seconds 2
if ($ProcessA.HasExited) { throw "Client A exited during startup with code $($ProcessA.ExitCode). See $A\electron.log." }
$ProcessB = Start-Process -FilePath $Runtime -WorkingDirectory $RuntimeDir -ArgumentList $ArgsB -PassThru
Start-Sleep -Seconds 3
if ($ProcessA.HasExited) { throw "Client A exited after Client B started. See $A\electron.log and $B\electron.log" }
if ($ProcessB.HasExited) { throw "Client B exited during startup with code $($ProcessB.ExitCode). See $B\electron.log." }
function Wait-ForClientReady([object]$Process, [string]$RootPath, [string]$Label) {
    $readyPath = Join-Path $RootPath 'ocra-startup-ready.json'
    $failurePath = Join-Path $RootPath 'ocra-startup-failure.json'
    $deadline = (Get-Date).AddSeconds(105)
    do {
        if (Test-Path -LiteralPath $failurePath) {
            $failure = Get-Content -LiteralPath $failurePath -Raw | ConvertFrom-Json
            throw ("Client $Label startup failed at $($failure.stage): $($failure.message). Report: $failurePath")
        }
        if ($Process.HasExited) { throw "Client $Label exited before startup completed with code $($Process.ExitCode). Log: $(Join-Path $RootPath 'electron.log')" }
        if (Test-Path -LiteralPath $readyPath) {
            $ready = Get-Content -LiteralPath $readyPath -Raw | ConvertFrom-Json
            if ($ready.status -eq 'ready' -and [int]$ready.pid -eq [int]$Process.Id) { return }
        }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    $lastStage = 'unknown'
    $eventsPath = Join-Path $RootPath 'ocra-startup-events.jsonl'
    if (Test-Path -LiteralPath $eventsPath) {
        $last = Get-Content -LiteralPath $eventsPath -Tail 1
        if ($last) { try { $lastStage = (ConvertFrom-Json -InputObject $last).stage } catch {} }
    }
    throw "Client $Label did not report startup readiness within 105 seconds. Last stage: $lastStage. Logs: $eventsPath and $(Join-Path $RootPath 'electron.log')"
}
Wait-ForClientReady $ProcessA $A 'A'
Wait-ForClientReady $ProcessB $B 'B'
Write-Host "Client A PID: $($ProcessA.Id)  root: $A  Tor: 24000/24001"
Write-Host "Client B PID: $($ProcessB.Id)  root: $B  Tor: 24100/24101"
Write-Host 'Both Ocra clients confirmed their main windows initialized; two isolated transparency witness agents are ready.'
