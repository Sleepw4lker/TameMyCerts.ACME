#Requires -Version 5.1
<#
.SYNOPSIS
    Runs the fast test suite against SQL Server Express instead of SQLite.

.DESCRIPTION
    The persistence model stays provider-neutral (ADR 0006), and this is the proof: the same tests
    that run on SQLite run here on a SQL Server. Each test creates a database of its own, through
    the same provisioner the installer uses (simple recovery, capped log; ADR 0021), and drops it
    afterwards.

    With no connection string given, SQL Server Express LocalDB is used: an instance is created if
    it does not exist and started. LocalDB is the Express engine, with the Express edition's limits,
    so what passes here passes on a full Express instance.

    The suite is built with the .NET SDK first. -NoBuild runs the test executables already built at
    their build output paths instead, which is where the lab finds them: the build's
    TameMyCerts.Acme.ElevatedTiers.zip, unpacked over the sources of its commit, puts them there, so a
    host with SQL Server and the .NET runtime but no SDK can run the tier. Windows PowerShell 5.1 runs
    this script as well as PowerShell 7, since the lab's hosts have only the former.

.EXAMPLE
    ./build/Test-SqlServer.ps1

.EXAMPLE
    ./build/Test-SqlServer.ps1 -NoBuild -ConnectionString 'Server=.\SQLEXPRESS;Integrated Security=true;Encrypt=false' `
        -ResultsDirectory C:\Acme\results\sql-server
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    [string] $Configuration = 'Release',

    # The target framework of every project; by default the one build/TestTiers names.
    [string] $TargetFramework = '',

    # A connection string to a server the tests may create and drop databases on. The database it
    # names is ignored. Defaults to a LocalDB instance.
    [string] $ConnectionString = '',

    # The LocalDB instance to use when no connection string is given.
    [string] $InstanceName = 'TameMyCertsAcmeTests',

    # Run the test executables already built for -Configuration, rather than build the suite.
    [switch] $NoBuild,

    # A folder for a JUnit report per test project, <project>.xml. None by default.
    [string] $ResultsDirectory = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot

Import-Module (Join-Path $PSScriptRoot 'TestTiers/TestTiers.psd1') -Force

if (-not $ConnectionString) {
    $ConnectionString = Get-LocalDbConnectionString -InstanceName $InstanceName
}

if (-not $NoBuild) {
    dotnet build (Join-Path $repository 'TameMyCerts.Acme.slnx') --configuration $Configuration --nologo
    if ($LASTEXITCODE -ne 0) { throw "Build failed." }

    # The private lab tools' own solutions under tests/, as build/Measure-Coverage.ps1 builds them.
    foreach ($solution in @(Get-ChildItem (Join-Path $repository 'tests') -Filter '*.slnx' -File -Recurse -Depth 1)) {
        dotnet build $solution.FullName --configuration $Configuration --nologo
        if ($LASTEXITCODE -ne 0) { throw "Building $($solution.Name) failed." }
    }
}

$env:TAMEMYCERTS_ACME_TEST_SQLSERVER = $ConnectionString

$selection = @{ Repository = $repository; Configuration = $Configuration }
if ($TargetFramework) { $selection.TargetFramework = $TargetFramework }
$executables = [ordered]@{}
foreach ($testProject in Get-TestExecutable @selection) {
    $executables[$testProject.Name] = $testProject.Executable
}

# A missing executable is named before anything runs, rather than counted as one more failed project.
$missing = @($executables.Values | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
if ($missing.Count -gt 0) {
    $hint = if ($NoBuild) {
        'With -NoBuild they must have been built already: the lab takes them from the build''s ' +
        'TameMyCerts.Acme.ElevatedTiers.zip, which a build from before that file existed does not have.'
    } else {
        'The build did not leave them where they were expected.'
    }
    throw "Test executables are missing: $($missing -join ', '). $hint"
}

if ($ResultsDirectory) { New-Item -ItemType Directory -Force -Path $ResultsDirectory | Out-Null }

$failed = @()

foreach ($name in $executables.Keys) {
    Write-Host "Running $name against SQL Server..." -ForegroundColor Cyan

    $arguments = @()
    if ($ResultsDirectory) {
        $arguments = @(
            '--results-directory', $ResultsDirectory
            '--report-xunit-junit', '--report-xunit-junit-filename', "$name.xml"
        )
    }

    & $executables[$name] @arguments
    if ($LASTEXITCODE -ne 0) { $failed += $name }
}

if ($failed.Count -gt 0) {
    throw "Failed against SQL Server: $($failed -join ', ')."
}

Write-Host 'Every test project passed against SQL Server.' -ForegroundColor Green
