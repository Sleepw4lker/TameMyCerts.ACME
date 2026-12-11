#Requires -Version 7.6
<#
.SYNOPSIS
    Runs the fast test suite under coverlet and enforces the branch coverage floor.

.DESCRIPTION
    ADR 0010 defines "fully covered" as 100% branch coverage of everything above the adapter layer.
    Adapters carry [ExcludeFromCodeCoverage], which coverlet honours, so the figure this script
    reports is the figure that ADR means. Code a source generator wrote ([GeneratedCode], such as the
    [LoggerMessage] methods with their IsEnabled branch) is not ours to cover and is excluded too.

    Coverage is measured per test project and the reports are merged, because several test projects
    exercise the same assemblies and only their union is meaningful.

.PARAMETER ProjectTimeout
    How long one test project may take under coverlet before it counts as hung. One that is still
    running then is killed with everything it started, its output so far is printed with the
    processes that were still running, and the script fails naming it (#1548).
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    [string] $Configuration = 'Release',
    [int] $Threshold = 100,
    [string] $TargetFramework = 'net10.0-windows',
    # The server's tests take about two minutes under coverlet and every other project well under
    # one, on a runner busy with several pull requests at once too. Twenty minutes is several times
    # that, so only a hang reaches it, and still ends inside the CI job's own limit.
    [timespan] $ProjectTimeout = [timespan]::FromMinutes(20)
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot
$artifacts = Join-Path $repository 'artifacts/coverage'
$reports = Join-Path $artifacts 'reports'

if (Test-Path $artifacts) { Remove-Item $artifacts -Recurse -Force }
New-Item -ItemType Directory -Force -Path $reports | Out-Null

dotnet build (Join-Path $repository 'TameMyCerts.Acme.slnx') --configuration $Configuration --nologo
if ($LASTEXITCODE -ne 0) { throw "Build failed." }

# A tool that only runs in the private lab keeps its projects in a solution of its own under tests/,
# since the published solution may not name them. Its tests are measured like every other project's.
foreach ($solution in @(Get-ChildItem (Join-Path $repository 'tests') -Filter '*.slnx' -File -Recurse -Depth 1)) {
    dotnet build $solution.FullName --configuration $Configuration --nologo
    if ($LASTEXITCODE -ne 0) { throw "Building $($solution.Name) failed." }
}

$testProjects = Get-ChildItem (Join-Path $repository 'tests') -Directory |
    Where-Object { Test-Path (Join-Path $_.FullName "$($_.Name).csproj") }

# Two lanes run at the same time: the server's tests alone in one, every other project one after
# another in the second. The server's classes already run in parallel and keep nearly every core
# busy, so more concurrent projects only compete with it (every project's own time grew when all
# ran at once, and the step took as long as running them serially); the other projects together
# take less time than the server's. Every test database is unique, listeners use port 0 and temp
# folders carry unique names, so the lanes do not disturb each other. Each project's output goes to
# its own file and is printed whole when the project is done, so the log stays readable.
$logs = Join-Path $artifacts 'logs'
New-Item -ItemType Directory -Force -Path $logs | Out-Null

# Read by the blocks below, which the analyser does not follow into.
$projectLimit = $ProjectTimeout

$startMeasurement = {
    param([System.IO.DirectoryInfo] $TestProject, [string] $Framework)

    $binaries = Join-Path $TestProject.FullName "bin/$Configuration/$Framework"
    $executable = Join-Path $binaries "$($TestProject.Name).exe"
    $report = Join-Path $reports "$($TestProject.Name).cobertura.xml"
    $log = Join-Path $logs "$($TestProject.Name).log"

    # One string, so that the test executable's own options reach coverlet as one --targetargs value.
    # A test still running after a minute is named in the output ("[Long Running Test]"), and again
    # every minute after, so that the output of a project killed at the limit says which test hung.
    $arguments = "coverlet `"$binaries`" --target `"$executable`" " +
    '--targetargs "--long-running 60 --xunit-diagnostics on" ' +
    '--include "[TameMyCerts.Acme.*]*" --exclude "[*.Tests]*" ' +
    "--exclude-by-attribute GeneratedCode --skipautoprops --format cobertura --output `"$report`""

    Write-Host "Measuring $($TestProject.Name)..." -ForegroundColor Cyan
    $process = Start-Process -FilePath 'dotnet' -ArgumentList $arguments -WorkingDirectory $binaries `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err" -NoNewWindow -PassThru
    # Holds the process handle from the start: the server's lane is waited for only once the other
    # lane is done, and without a handle its exit code would be read through a process ID that may
    # be gone or reused by then.
    $null = $process.Handle
    $deadline = [DateTime]::UtcNow + $projectLimit
    [pscustomobject] @{ Name = $TestProject.Name; Log = $log; Process = $process; Deadline = $deadline }
}

# Every process started under the given one, children before their parents, with what they ran.
$processTree = {
    param([int] $ProcessId)

    $all = @(Get-CimInstance -ClassName Win32_Process -Property ProcessId, ParentProcessId, Name, CommandLine)
    $below = {
        param([int] $ParentId)
        foreach ($child in @($all | Where-Object ParentProcessId -EQ $ParentId)) { & $below $child.ProcessId; $child }
    }
    & $below $ProcessId
}

$completeMeasurement = {
    param([pscustomobject] $Measurement)

    $remaining = [Math]::Max(0, [int] ($Measurement.Deadline - [DateTime]::UtcNow).TotalMilliseconds)
    if ($Measurement.Process.WaitForExit($remaining)) {
        $null = $Measurement.Process.WaitForExit(30000) # settles the exit code; bounded like every wait here
        $exitCode = $Measurement.Process.ExitCode
        Write-Host "===== $($Measurement.Name) (exit code $exitCode) =====" -ForegroundColor Cyan
        Get-Content -LiteralPath $Measurement.Log, "$($Measurement.Log).err" | Write-Host
        if ($exitCode -ne 0) { $Measurement.Name }
        return
    }

    # Which of coverlet and the test executable was still running says whether the tests hung or
    # coverlet did; the project's output names any test that ran for more than a minute.
    $running = @(& $processTree $Measurement.Process.Id)
    $Measurement.Process.Kill($true)
    $null = $Measurement.Process.WaitForExit(30000)
    $minutes = [Math]::Round($projectLimit.TotalMinutes, 2)
    Write-Host "===== $($Measurement.Name) (TIMED OUT after $minutes minutes, killed) =====" -ForegroundColor Red
    Get-Content -LiteralPath $Measurement.Log, "$($Measurement.Log).err" | Write-Host
    Write-Host "Still running when it was killed, under process $($Measurement.Process.Id):"
    $running | ForEach-Object { Write-Host "  $($_.ProcessId) $($_.Name): $($_.CommandLine)" }
    "$($Measurement.Name) (timed out after $minutes minutes; its output so far is above)"
}

$serverTests = @($testProjects | Where-Object Name -EQ 'TameMyCerts.Acme.Server.Tests')
$otherTests = @($testProjects | Where-Object Name -NE 'TameMyCerts.Acme.Server.Tests' | Sort-Object Name)

$server = foreach ($testProject in $serverTests) { & $startMeasurement $testProject $TargetFramework }
$failed = @()
foreach ($testProject in $otherTests) {
    $failed += @(& $completeMeasurement (& $startMeasurement $testProject $TargetFramework))
}
foreach ($measurement in $server) { $failed += @(& $completeMeasurement $measurement) }
if ($failed) { throw "$($failed -join ', ') failed." }

dotnet reportgenerator `
    "-reports:$reports/*.cobertura.xml" `
    "-targetdir:$artifacts" `
    '-reporttypes:Cobertura;JsonSummary;TextSummary'
if ($LASTEXITCODE -ne 0) { throw "Merging coverage reports failed." }

Get-Content (Join-Path $artifacts 'Summary.txt') | Write-Host

$summary = Get-Content (Join-Path $artifacts 'Summary.json') -Raw | ConvertFrom-Json
$branchCoverage = [double] $summary.summary.branchcoverage

Write-Host "Branch coverage above the adapter layer: $branchCoverage%" -ForegroundColor Cyan

if ($branchCoverage -lt $Threshold) {
    throw "Branch coverage $branchCoverage% is below the required $Threshold%."
}
