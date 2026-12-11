#Requires -Version 7.6
<#
.SYNOPSIS
    Downloads pinned PowerShell modules from the organisation's package mirror into a folder, checks
    each against its pinned SHA-256 and unpacks it there, for CI to import by path.

.DESCRIPTION
    CI takes PSScriptAnalyzer and Pester from the organisation's package mirror, never from the
    PowerShell Gallery, and installs nothing on the Windows runner. Each module is the mirror's
    generic package mirror-psgallery-<lowercase module name>, holding the file <Module>.<version>.nupkg.
    The workflow pins the version and the SHA-256 of that file; a bump mirrors the new version first
    and then changes both pins together.

    Each .nupkg is downloaded, checked against its pinned checksum and unpacked into a folder of its
    own under -Destination, where the caller imports <Destination>/<Module>/<Module>.psd1 by path. A
    .nupkg is a zip of the module's folder plus NuGet's own metadata, which is harmless. PSResourceGet
    is not used at all: its repository list lives in the runner account's profile, so registering the
    mirror or unregistering the PowerShell Gallery there would outlive the job and change what every
    other job on the runner sees. Neither module has RequiredModules, so unpacking is all that saving
    it with PSResourceGet would have done.

    The same steps as the organisation's repository template, kept in a script here because several
    jobs run them.

    In a workflow (GITHUB_ENV set) the folder is exported as MIRROR_MODULES for the job's later steps.

.EXAMPLE
    ./build/Save-MirroredModule.ps1 -MirrorBase 'https://forge.example/api/packages/org/generic' -Module @(
        @{ Name = 'Pester'; Version = '6.2.0'; Sha256 = '<sha-256 of Pester.6.2.0.nupkg>' })
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    # The mirror's generic package address, without a trailing slash: <server>/api/packages/<owner>/generic.
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $MirrorBase,

    # The modules to fetch, each a hashtable with Name, Version and Sha256 (of the .nupkg file).
    [Parameter(Mandatory)]
    [hashtable[]] $Module,

    # Where the modules are unpacked, one folder per module. mirror-modules in the job's temp folder by
    # default. Emptied first.
    [string] $Destination
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
if (-not $Destination) { $Destination = Join-Path $temp 'mirror-modules' }
$downloads = Join-Path $temp 'mirror-downloads'
foreach ($folder in $downloads, $Destination) {
    if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
    $null = New-Item -ItemType Directory -Path $folder
}

foreach ($pin in $Module) {
    $file = "$($pin.Name).$($pin.Version).nupkg"
    $package = "mirror-psgallery-$($pin.Name.ToLowerInvariant())"
    $nupkg = Join-Path $downloads $file
    Write-Host "Downloading $file from the package mirror ($package $($pin.Version))."
    $download = @{
        Uri               = "$MirrorBase/$package/$($pin.Version)/$file"
        OutFile           = $nupkg
        MaximumRetryCount = 3
        RetryIntervalSec  = 5
    }
    Invoke-WebRequest @download

    $actual = (Get-FileHash -LiteralPath $nupkg -Algorithm SHA256).Hash
    if ($actual -ne $pin.Sha256) {
        throw "$file has SHA-256 $actual, but $($pin.Sha256) is pinned."
    }
    Write-Host "$file matches the pinned SHA-256."

    $target = Join-Path $Destination $pin.Name
    [System.IO.Compression.ZipFile]::ExtractToDirectory($nupkg, $target)
    $manifest = Test-ModuleManifest -Path (Join-Path $target "$($pin.Name).psd1")
    if ($manifest.Version -ne [version] $pin.Version) {
        throw "$file holds $($pin.Name) $($manifest.Version), not $($pin.Version)."
    }
    Write-Host "$($pin.Name) $($manifest.Version) unpacked to $target."
}

if ($env:GITHUB_ENV) {
    "MIRROR_MODULES=$Destination" | Out-File -Append -LiteralPath $env:GITHUB_ENV
}
