#Requires -Version 7.6
<#
.SYNOPSIS
    Builds the tree that is published to GitHub and runs the tests that read the repository's files in it.

.DESCRIPTION
    Each release publishes the paths listed in .forgejo/github-sync/include (ADR 0031), which leave
    out the User Guide's sources and the ADRs (ADR 0040) and, of tests/, everything but the fast
    suite's unit-test projects (ADR 0097). A clone of that snapshot has to build and
    pass the fast suite all the same, and nothing else would notice a test or a script that has
    started to need a file the snapshot does not hold.

    This script extracts the listed paths of HEAD (committed files only) into a temporary folder
    outside the working tree, builds the server's test project there, and runs the classes that
    read documents (DocumentationTests and AuditChannelSchemaTests), which must skip rather than
    fail. With -Full it builds the whole solution and runs every test project of the fast suite.
    It then checks that the scripts that need the guide's sources stop with a message that says so.

    Runs as the fast suite does in CI: no SQL Server, no elevation.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    [string] $Configuration = 'Release',
    [string] $TargetFramework = 'net10.0-windows',

    # Build the whole solution and run every test project, not only the document tests.
    [switch] $Full,

    # Where to extract the snapshot. A new folder in the temporary directory by default; it is
    # removed afterwards unless -Keep is given.
    [string] $Destination,

    [switch] $Keep
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot
$includeFile = Join-Path $repository '.forgejo/github-sync/include'

$paths = Get-Content -LiteralPath $includeFile |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -and -not $_.StartsWith('#') }

if (-not $Destination) {
    $Destination = Join-Path ([IO.Path]::GetTempPath()) "published-snapshot-$([Guid]::NewGuid().ToString('N'))"
}
if ((Test-Path -LiteralPath $Destination) -and (Get-ChildItem -LiteralPath $Destination -Force)) {
    throw "$Destination is not empty."
}
New-Item -ItemType Directory -Path $Destination -Force | Out-Null

try {
    $archive = Join-Path ([IO.Path]::GetTempPath()) "snapshot-$([Guid]::NewGuid().ToString('N')).zip"
    git -C $repository archive --format=zip --output=$archive HEAD -- @paths
    if ($LASTEXITCODE -ne 0) { throw 'git archive failed; does every line of the include list name a tracked path?' }

    Expand-Archive -LiteralPath $archive -DestinationPath $Destination
    Remove-Item -LiteralPath $archive

    Write-Host "Published snapshot extracted to $Destination" -ForegroundColor Cyan

    # The guide's sources and the ADRs (ADR 0040), and every suite of tests/ but the unit-test
    # projects, and the two lab scripts of build/ (ADR 0097).
    $unpublishedPaths = @(
        'docs/operations', 'docs/clients', 'docs/images', 'docs/adr'
        'tests/Lab', 'tests/Interoperability', 'tests/LoadDriver', 'tests/TameMyCerts.Acme.LoadDriver.Tests'
        'tests/Installer', 'tests/AuditChannel', 'tests/PesterRun'
        'build/Update-InteroperabilityPins.ps1', 'build/Test-PackageText.ps1'
    )
    foreach ($unpublished in $unpublishedPaths) {
        if (Test-Path -LiteralPath (Join-Path $Destination $unpublished)) {
            throw "$unpublished is in the snapshot; the include list publishes it."
        }
    }

    # Of tests/, only unit-test projects (a TameMyCerts.Acme.*.Tests folder holding a project file of
    # its own name) and the Directory.Build.props they build with.
    foreach ($entry in Get-ChildItem -LiteralPath (Join-Path $Destination 'tests') -Force) {
        $isProps = -not $entry.PSIsContainer -and $entry.Name -eq 'Directory.Build.props'
        $projectFile = Join-Path $entry.FullName "$($entry.Name).csproj"
        $isTestFolder = $entry.PSIsContainer -and $entry.Name -like 'TameMyCerts.Acme.*.Tests'
        $isUnitTestProject = $isTestFolder -and (Test-Path -LiteralPath $projectFile -PathType Leaf)
        if (-not ($isProps -or $isUnitTestProject)) {
            throw "tests/$($entry.Name) is in the snapshot; of tests/, only the unit-test projects are published."
        }
    }

    Push-Location $Destination
    try {
        if ($Full) {
            dotnet build TameMyCerts.Acme.slnx --configuration $Configuration --nologo
            if ($LASTEXITCODE -ne 0) { throw 'The snapshot does not build.' }

            $executables = Get-ChildItem -Path 'tests' -Directory |
                Where-Object { $_.Name -like 'TameMyCerts.Acme.*.Tests' } |
                ForEach-Object { Join-Path $_.FullName "bin/$Configuration/$TargetFramework/$($_.Name).exe" }
            $arguments = @()
        } else {
            $project = 'tests/TameMyCerts.Acme.Server.Tests'
            dotnet build $project --configuration $Configuration --nologo
            if ($LASTEXITCODE -ne 0) { throw 'The snapshot does not build.' }

            $executables = @("$project/bin/$Configuration/$TargetFramework/TameMyCerts.Acme.Server.Tests.exe")
            $arguments = '--filter-class', '*.DocumentationTests', '--filter-class', '*.AuditChannelSchemaTests'
        }

        foreach ($executable in $executables) {
            Write-Host "Running $executable" -ForegroundColor Cyan
            & $executable @arguments
            if ($LASTEXITCODE -ne 0) { throw "$executable failed in the snapshot (exit code $LASTEXITCODE)." }
        }

        # The scripts that read the guide's sources stop with a message that says why.
        $bash = Get-Command bash -ErrorAction SilentlyContinue
        if ($bash) {
            $output = & $bash.Source build/Build-Manual.sh 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0 -or $output -notmatch 'not part of this distribution') {
                throw "build/Build-Manual.sh should stop with 'not part of this distribution' in the snapshot: $output"
            }
        }
        foreach ($script in 'build/Test-Licences.ps1', 'build/Update-Sbom.ps1') {
            $stopped = $null
            try { & (Join-Path $Destination $script) *>&1 | Out-Null } catch { $stopped = $_.Exception.Message }
            if (-not $stopped -or $stopped -notmatch 'not part of this distribution') {
                throw "$script should stop with 'not part of this distribution' in the snapshot (got: $stopped)."
            }
        }
    } finally {
        Pop-Location
    }

    Write-Host 'The published snapshot builds and its tests pass.' -ForegroundColor Green
} finally {
    if (-not $Keep) {
        Remove-Item -LiteralPath $Destination -Recurse -Force -ErrorAction SilentlyContinue
    }
}
