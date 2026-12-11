#Requires -Version 7.6
<#
.SYNOPSIS
    Writes the NuGet packages the installer redistributes into the Software Bill of Materials, or
    checks that the committed list is current.

.DESCRIPTION
    Publishes the ACME Server and the deployment tool through build/Publish-InstallerPayload.ps1, as
    build/Build-Installer.ps1 does, reads the dependency manifests (*.deps.json) the publish wrote,
    and keeps the packages that deliver at least one file into the published folder: a package that
    is only compiled against, or whose files the publish leaves out, is not redistributed and is not
    listed. Each package is joined with its .nuspec in the NuGet global packages folder for its
    vendor (the nuspec's authors, verbatim) and its licence (the SPDX expression, or the title of the
    licence file for a package that ships its terms as a file).

    The table is written between the markers `<!-- sbom:begin -->` and `<!-- sbom:end -->` in
    docs/operations/software-bill-of-materials.md and nowhere else; the prose around it is written
    by hand. The output carries no date and is sorted by package id, so an unchanged dependency
    graph produces an unchanged file.

    CI runs this script with -Check, which fails when the committed table is not what a fresh
    publish would write. Run it without -Check after changing a package reference or a package
    version, and commit the result.

.EXAMPLE
    ./build/Update-Sbom.ps1

    Rewrites the table in the Software Bill of Materials.

.EXAMPLE
    ./build/Update-Sbom.ps1 -Check

    Fails if the committed table differs from what the current dependency graph produces.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    # Compare instead of write: fail, naming the difference, when the committed table is stale.
    [switch] $Check,

    # The build configuration to publish.
    [string] $Configuration = 'Release'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot
$document = Join-Path $repository 'docs/operations/software-bill-of-materials.md'
$publishFolder = Join-Path $repository 'artifacts/sbom/publish'

# The table's markers, columns and escaping, shared with the licence gate that reads it back.
Import-Module (Join-Path $PSScriptRoot 'SbomTable/SbomTable.psd1') -Force

function Get-GlobalPackagesFolder {
    <#
    .SYNOPSIS
    Returns the NuGet global packages folder, where restore leaves each package's nuspec.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $output = dotnet nuget locals global-packages --list
    if ($LASTEXITCODE -ne 0) { throw 'dotnet could not report the NuGet global packages folder.' }
    $line = $output | Where-Object { $_ -match '^global-packages:' } | Select-Object -First 1
    if (-not $line) { throw 'dotnet did not report a global-packages folder.' }
    ($line -replace '^global-packages:\s*', '').Trim()
}

function Get-DirectPackageId {
    <#
    .SYNOPSIS
    Returns the ids of the packages a project of the solution references itself.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    $ids = foreach ($project in Get-ChildItem (Join-Path $repository 'src') -Recurse -Filter *.csproj) {
        $xml = [xml] (Get-Content -LiteralPath $project.FullName -Raw)
        foreach ($reference in $xml.SelectNodes('//PackageReference')) {
            $reference.GetAttribute('Include')
        }
    }

    @($ids | Sort-Object -Unique)
}

function Get-LicenceName {
    <#
    .SYNOPSIS
    Returns the licence a nuspec declares, as an SPDX expression or the title of its licence file.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        # The nuspec's metadata element.
        [Parameter(Mandatory)]
        [System.Xml.XmlElement] $Metadata,

        # The folder the package was extracted to.
        [Parameter(Mandatory)]
        [string] $PackageFolder
    )

    $license = $Metadata.SelectSingleNode('*[local-name()="license"]')
    if (-not $license) { throw "The package in $PackageFolder declares no <license> element." }

    if ($license.GetAttribute('type') -eq 'expression') { return $license.InnerText.Trim() }

    # A licence shipped as a file: its own title says what the terms are. Read from the file so that
    # the table states what the package contains rather than what a reviewer once remembered.
    $file = Join-Path $PackageFolder $license.InnerText.Trim()
    $title = Get-Content -LiteralPath $file |
        Where-Object { $_.Trim() } |
        Select-Object -First 1
    if (-not $title) { throw "The licence file $file is empty." }

    [Globalization.CultureInfo]::InvariantCulture.TextInfo.ToTitleCase($title.Trim().ToLowerInvariant())
}

if (-not (Test-Path -LiteralPath $document)) {
    throw "$document does not exist. The User Guide sources are not part of this distribution (ADR 0040); " +
    'the Software Bill of Materials is kept in the project''s own repository.'
}

if (Test-Path -LiteralPath $publishFolder) { Remove-Item -LiteralPath $publishFolder -Recurse -Force }
New-Item -ItemType Directory -Force -Path $publishFolder | Out-Null

# The publish build/Build-Installer.ps1 stages the installer's payload with, so that what is listed
# is what the installer carries.
& (Join-Path $PSScriptRoot 'Publish-InstallerPayload.ps1') -Output $publishFolder -Configuration $Configuration

$present = @{}
foreach ($file in Get-ChildItem -LiteralPath $publishFolder -Recurse -File) {
    $present[$file.Name.ToLowerInvariant()] = $true
}

$packagesFolder = Get-GlobalPackagesFolder
$direct = Get-DirectPackageId
$packages = @{}

foreach ($manifest in Get-ChildItem -LiteralPath $publishFolder -Filter *.deps.json) {
    $deps = Get-Content -LiteralPath $manifest.FullName -Raw | ConvertFrom-Json -AsHashtable
    $targetName = @($deps.targets.Keys | Where-Object { $_ -like '*/win-x64' })
    if ($targetName.Count -ne 1) { throw "$($manifest.Name) has no single win-x64 target." }
    $target = $deps.targets[$targetName[0]]

    foreach ($key in $target.Keys) {
        if ($deps.libraries[$key].type -ne 'package' -or $packages.ContainsKey($key)) { continue }

        $delivered = foreach ($kind in 'runtime', 'native', 'resources') {
            if ($target[$key].ContainsKey($kind)) { $target[$key][$kind].Keys }
        }
        $shipped = @($delivered | Where-Object { $present[[IO.Path]::GetFileName($_).ToLowerInvariant()] })
        if (-not $shipped) { continue }

        $id, $version = $key -split '/'
        $folder = Join-Path (Join-Path $packagesFolder $id.ToLowerInvariant()) $version
        $nuspec = Get-ChildItem -LiteralPath $folder -Filter *.nuspec -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if (-not $nuspec) { throw "No nuspec for $key in $folder; restore the solution first." }

        $metadata = ([xml] (Get-Content -LiteralPath $nuspec.FullName -Raw)).package.metadata
        $packages[$key] = [pscustomobject]@{
            Id           = $id
            Version      = $version
            Vendor       = [string] $metadata.authors
            Licence      = Get-LicenceName -Metadata $metadata -PackageFolder $folder
            Relationship = if ($id -in $direct) { 'Direct' } else { 'Transitive' }
        }
    }
}

if ($packages.Count -eq 0) { throw 'No package was found in the published output.' }

# Ordinal, so that the order does not depend on the culture of the machine that runs the script.
$rows = [System.Collections.Generic.List[object]]::new([object[]] @($packages.Values))
$rows.Sort([Comparison[object]] {
        param($left, $right)
        $byId = [string]::CompareOrdinal($left.Id, $right.Id)
        if ($byId -ne 0) { return $byId }
        [string]::CompareOrdinal($left.Version, $right.Version)
    })

$text = (Get-Content -LiteralPath $document -Raw).Replace("`r`n", "`n")
$updated = ConvertTo-SbomDocument -Text $text -Package $rows.ToArray() -Path $document

if ($Check) {
    if ($updated -ne $text) {
        throw "The table in docs/operations/software-bill-of-materials.md is out of date. " +
        "Run ./build/Update-Sbom.ps1 and commit the result. It would list $($rows.Count) packages."
    }
    Write-Host "The Software Bill of Materials is current ($($rows.Count) packages)." -ForegroundColor Green
    return
}

[IO.File]::WriteAllText($document, $updated, [Text.UTF8Encoding]::new($false))
Write-Host "Wrote $($rows.Count) packages to $document" -ForegroundColor Green
