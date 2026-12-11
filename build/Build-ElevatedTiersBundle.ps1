#Requires -Version 7.6
<#
.SYNOPSIS
    Builds the test executables and the AuditChannelTool, and packs them into one zip for the lab.

.DESCRIPTION
    The SQL Server tier (build/Test-SqlServer.ps1) and the audit channel tier (tests/AuditChannel) run
    in the lab, on the ACME Host after the Uninstall phase (tests/Lab/README.md, phase ElevatedTiers).
    That host has the .NET runtime but no SDK, and downloads nothing, so the build hands it what the two
    tiers would otherwise build: every test project's executable and the AuditChannelTool, built for
    -Configuration.

    Each file goes into the zip under its path relative to the repository, the build output path it
    was built to (tests/<project>/bin/<configuration>/<framework>/..., build/AuditChannel/
    AuditChannelTool/bin/...). Unpacked over the sources of the same commit, the files land where
    Test-SqlServer.ps1 -NoBuild and Invoke-AuditChannelTests.ps1 -NoBuild look for them, and where the
    test harness finds the working tree above its binaries.

    The workflow publishes the zip beside the signed installer in the package registry
    (.forgejo/workflows/build.yml). Nothing in it is signed or installed anywhere: it is test code.

.EXAMPLE
    ./build/Build-ElevatedTiersBundle.ps1 -Path ./artifacts/dist/TameMyCerts.Acme.ElevatedTiers.zip
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    # The zip to write. An existing file is replaced.
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $Path,

    # The build configuration, which the tiers' -NoBuild runs expect to be Release.
    [string] $Configuration = 'Release',

    # The target framework of every project; by default the one build/TestTiers names.
    [string] $TargetFramework = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot

Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath 'TestTiers/TestTiers.psd1') -Force

# The test projects Test-SqlServer.ps1 runs, by the rule it finds them with, and the tool.
$selection = @{ Configuration = $Configuration }
if ($TargetFramework) { $selection.TargetFramework = $TargetFramework }
$tool = Join-Path $repository 'build/AuditChannel/AuditChannelTool/AuditChannelTool.csproj'
$projects = @(Get-TestExecutable -Repository $repository @selection)
$projects += Get-ProjectExecutable -Project $tool @selection

foreach ($project in $projects) {
    Write-Host "Building $([IO.Path]::GetRelativePath($repository, $project.Project))..." -ForegroundColor Cyan
    dotnet build $project.Project --configuration $Configuration --nologo
    if ($LASTEXITCODE -ne 0) { throw "Building $($project.Project) failed." }

    if (-not (Test-Path -LiteralPath $project.Executable -PathType Leaf)) {
        throw "The build of $($project.Project) left no $($project.Executable)."
    }
}

$target = [IO.Path]::GetFullPath($Path)
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }

$zip = [IO.Compression.ZipFile]::Open($target, [IO.Compression.ZipArchiveMode]::Create)
try {
    $count = 0
    foreach ($project in $projects) {
        foreach ($file in Get-ChildItem -LiteralPath $project.Output -Recurse -File) {
            # Forward slashes, so that any unzip, on Windows or on the lab's Linux runner, makes folders of them.
            $entry = [IO.Path]::GetRelativePath($repository, $file.FullName).Replace('\', '/')
            $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip, $file.FullName, $entry, [IO.Compression.CompressionLevel]::Optimal)
            $count++
        }
    }
} finally {
    $zip.Dispose()
}

$size = (Get-Item -LiteralPath $target).Length
$summary = 'Packed {0} files of {1} projects into {2} ({3:N0} MB).' -f $count, $projects.Count, $target, ($size / 1MB)
Write-Host $summary -ForegroundColor Green
