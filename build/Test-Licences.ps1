#Requires -Version 7.6
<#
.SYNOPSIS
    Fails if a package the installer redistributes carries a licence this project has not accepted.

.DESCRIPTION
    Reads the licence column of the Software Bill of Materials (docs/operations/software-bill-of-materials.md,
    written by build/Update-Sbom.ps1 from the payload the installer ships) and checks every row:

    * A licence that is in build/allowed-licenses.json is accepted.
    * Any other licence, which for a package that ships its terms as a file means the title of that
      file, is accepted only when build/reviewed-licences.json holds an entry for that package at
      that exact version. A version bump therefore fails this check until somebody has read the new
      terms and changed the entry (ADR 0074).
    * Microsoft.Identity.Client.NativeInterop is never accepted: its terms grant no right to
      redistribute, so the check fails for as long as the installer carries it.

    Packages that are only compiled against, used to test, or used to build are not redistributed
    and are not checked. The Software Bill of Materials is itself kept current by `Update-Sbom.ps1
    -Check`, a step of the same CI job.

    Every accepted licence other than Apache-2.0 also needs its text, named <SPDX identifier>.txt, in
    src/TameMyCerts.Acme.Installer/ThirdPartyLicences, the folder the installer installs: MIT needs
    MIT.txt, and a package under BSD-3-Clause fails the check until BSD-3-Clause.txt is added.

    Anything Apache-2.0 also needs an entry in NOTICE, and so does each reviewed package. The check
    here is the licence gate; keeping NOTICE complete is a review responsibility, because attribution
    text has to be copied rather than referenced.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    # The Software Bill of Materials whose table is checked.
    [string] $Document,

    # The licences accepted without a review: SPDX identifiers.
    [string] $AllowedLicences,

    # The packages accepted by a review of their terms, each pinned to the version reviewed.
    [string] $ReviewedLicences,

    # The folder the installer installs the licence texts from.
    [string] $LicenceTexts
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot
if (-not $Document) { $Document = Join-Path $repository 'docs/operations/software-bill-of-materials.md' }
if (-not (Test-Path -LiteralPath $Document)) {
    throw "$Document does not exist. The User Guide sources are not part of this distribution (ADR 0040); " +
    'the licence gate reads the Software Bill of Materials from the project''s own repository.'
}
if (-not $AllowedLicences) { $AllowedLicences = Join-Path $PSScriptRoot 'allowed-licenses.json' }
if (-not $ReviewedLicences) { $ReviewedLicences = Join-Path $PSScriptRoot 'reviewed-licences.json' }

# No review can accept these, whatever the file says.
if (-not $LicenceTexts) {
    $LicenceTexts = Join-Path $repository 'src/TameMyCerts.Acme.Installer/ThirdPartyLicences'
}

$neverAccepted = 'Microsoft.Identity.Client.NativeInterop'

# The table's markers, columns and escaping, shared with build/Update-Sbom.ps1, which writes it.
Import-Module (Join-Path $PSScriptRoot 'SbomTable/SbomTable.psd1') -Force

$rows = Get-SbomRow -Path $Document
if ($rows.Count -eq 0) { throw "$Document lists no package; the gate would pass vacuously." }

$allowed = @(Get-Content -LiteralPath $AllowedLicences -Raw | ConvertFrom-Json)
$reviewed = @(Get-Content -LiteralPath $ReviewedLicences -Raw | ConvertFrom-Json)

$problems = [System.Collections.Generic.List[string]]::new()
foreach ($row in $rows) {
    if ($row.Id -eq $neverAccepted) {
        $problems.Add("$($row.Id) $($row.Version): its terms grant no right to redistribute it, so the " +
            'installer must not carry it.')
        continue
    }

    if ($row.Licence -in $allowed) { continue }

    $review = $reviewed | Where-Object {
        $_.package -eq $row.Id -and $_.version -eq $row.Version -and $_.licence -eq $row.Licence
    }
    if ($review) { continue }

    $other = @($reviewed | Where-Object { $_.package -eq $row.Id })
    $hint = if ($other) {
        "Its reviewed entry is for version $($other.version -join ', ') under '$($other.licence -join "', '")'; " +
        'read the current terms and update build/reviewed-licences.json.'
    } else {
        'It is not in build/allowed-licenses.json and has no entry in build/reviewed-licences.json.'
    }
    $problems.Add("$($row.Id) $($row.Version): licence '$($row.Licence)' is not accepted. $hint")
}

# An accepted licence has obligations, and the one every permissive licence shares is that its text
# travels with the software. Apache-2.0 is the product's own licence (LICENSE); every other licence
# family in the table needs <SPDX identifier>.txt in the folder the installer installs. A package
# accepted by review has its own, named file, which Build-Installer.ps1 asserts.
foreach ($family in @($rows | Where-Object { $_.Licence -in $allowed -and $_.Licence -ne 'Apache-2.0' } |
            ForEach-Object { $_.Licence } | Sort-Object -Unique)) {
    if (-not (Test-Path -LiteralPath (Join-Path $LicenceTexts "$family.txt"))) {
        $problems.Add("The installer ships packages under '$family' but $LicenceTexts has no $family.txt, " +
            'so their licence text would not travel with them.')
    }
}

if ($problems.Count -gt 0) {
    $problems | ForEach-Object { Write-Host $_ -ForegroundColor Red }
    throw "$($problems.Count) licence problem(s) in the redistributed packages (ADR 0074)."
}

Write-Host "All $($rows.Count) redistributed packages carry an accepted licence." -ForegroundColor Green
