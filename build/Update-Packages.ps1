#Requires -Version 7.6
<#
.SYNOPSIS
    Moves every NuGet package and every .NET tool to the newest version the rules allow and
    regenerates the lock files, or, with -Check, reports what is outdated or known to be vulnerable
    and changes nothing.

.DESCRIPTION
    A release ships with current packages (ADR 0126). The upgrade is an ordinary pull request made
    before the release, with this script: it never runs inside the tag build, which would ship
    packages the tests never ran.

    Without -Check, it moves every PackageVersion in Directory.Packages.props and every tool in
    .config/dotnet-tools.json to the newest allowed version, then regenerates every packages.lock.json
    with `dotnet restore --force-evaluate`. It refuses to start when `dotnet --version` is not exactly
    the SDK global.json names: a lock file regenerated with another SDK can resolve differently from
    the one CI restores with, and CI then fails the locked restore (NU1004).

    The allowed version is the newest stable one (never a prerelease, never an unlisted version):
    - A package on the .NET release line (the list below, $DotNetLine) stays on the major version of
      the target framework in Directory.Build.props (ADR 0120): net10.0-windows means 10.x.
    - Every other package takes the newest minor or patch of its current major. A newer major is
      reported, never applied: it needs a pull request and a decision of its own.

    With -Check, it changes nothing and fails when a package or tool has a newer allowed version, or
    when a package any lock file holds, direct or transitive, or a tool is known to be vulnerable. A
    newer major is listed and does not fail it. The tag build runs it before a release is drafted,
    and a scheduled workflow runs it once a month on main.

    Versions and vulnerabilities come from the NuGet source's service index (nuget.org, as
    nuget.config names it, ADR 0116): the package registrations, and the vulnerability database
    NuGet audit reads. -Source points the script at another service index, a URL or a file; the
    script's tests point it at a fake one.

.EXAMPLE
    ./build/Update-Packages.ps1

    Upgrades the packages and tools, regenerates the lock files, and lists every change.

.EXAMPLE
    ./build/Update-Packages.ps1 -Check

    Lists what is outdated, what is known to be vulnerable and which newer majors exist, and fails on
    the first two.

.EXAMPLE
    ./build/Update-Packages.ps1 -DotNet C:\sdk\10.0.405\dotnet.exe

    Upgrades with the dotnet of a folder that holds only the pinned SDK, on a machine whose
    installed SDK is newer than the pin.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
[OutputType([pscustomobject])]
param(
    # Report only: change nothing, fail on an outdated or a known vulnerable package.
    [switch] $Check,

    # The NuGet service index: a URL, or the path of a JSON file whose resources name files.
    [ValidateNotNullOrEmpty()]
    [string] $Source = 'https://api.nuget.org/v3/index.json',

    # The dotnet that regenerates the lock files. Its SDK must be the one global.json names.
    [ValidateNotNullOrEmpty()]
    [string] $DotNet = 'dotnet',

    # The repository to work on.
    [ValidateNotNullOrEmpty()]
    [string] $RepositoryPath = (Split-Path -Parent $PSScriptRoot)
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# The packages on the .NET release line: they come out with each .NET release and carry its major
# version, so they stay on the target framework's major (ADR 0120). The first pattern that matches
# decides. ServicedWithRuntime marks those that move with each .NET servicing release (the monthly
# patch of the runtime and of ASP.NET Core): when one of them moves, the runtime moved too.
$DotNetLine = @(
    @{
        Pattern             = 'Microsoft.Extensions.TimeProvider.Testing'
        ServicedWithRuntime = $false
        Reason              = 'the .NET extensions repository: its major is the .NET major, its minor moves monthly'
    }
    @{
        Pattern             = 'Microsoft.EntityFrameworkCore*'
        ServicedWithRuntime = $false
        Reason              = 'EF Core ships with each .NET release and takes its version'
    }
    @{
        Pattern             = 'dotnet-ef'
        ServicedWithRuntime = $false
        Reason              = "EF Core's command-line tool, versioned with EF Core"
    }
    @{
        Pattern             = 'Microsoft.AspNetCore.*'
        ServicedWithRuntime = $true
        Reason              = 'ASP.NET Core, serviced with the ASP.NET Core runtime'
    }
    @{
        Pattern             = 'Microsoft.Extensions.*'
        ServicedWithRuntime = $true
        Reason              = 'libraries of the .NET runtime repository, serviced with the runtime'
    }
    @{
        Pattern             = 'Microsoft.Bcl.*'
        ServicedWithRuntime = $true
        Reason              = 'out-of-band libraries of the .NET runtime repository, serviced with the runtime'
    }
    @{
        Pattern             = 'System.*'
        ServicedWithRuntime = $true
        Reason              = 'libraries of the .NET runtime repository, serviced with the runtime'
    }
)

$severities = @('low', 'moderate', 'high', 'critical')

function Get-Json {
    <#
    .SYNOPSIS
    A JSON document from a URL or a file, as hashtables and arrays.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [string] $Location
    )

    if ($Location -match '^https?://') {
        $text = (Invoke-WebRequest -Uri $Location -UseBasicParsing).Content
        if ($text -is [byte[]]) { $text = [Text.Encoding]::UTF8.GetString($text) }
    } else {
        $text = [IO.File]::ReadAllText($Location)
    }
    return , (ConvertFrom-Json -InputObject $text -AsHashtable -Depth 64)
}

function Join-Location {
    <#
    .SYNOPSIS
    A location below a base URL or folder.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Base,

        [Parameter(Mandatory)]
        [string] $Child
    )

    return $Base.TrimEnd('/', '\') + '/' + $Child
}

function ConvertTo-PackageVersion {
    <#
    .SYNOPSIS
    A NuGet version: its numeric part as a [version], and whether it is a prerelease. $null when the
    text is not a version.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $Text
    )

    $plain = ($Text -split '\+', 2)[0]
    $parts = $plain -split '-', 2
    $numbers = @($parts[0] -split '\.')
    if ($numbers.Count -gt 4 -or @($numbers | Where-Object { $_ -notmatch '^\d+$' }).Count -gt 0) {
        return $null
    }
    while ($numbers.Count -lt 2) { $numbers += '0' }
    return [pscustomobject]@{
        Text       = $Text
        Version    = [version] ($numbers -join '.')
        Prerelease = $parts.Count -gt 1
    }
}

function Test-InVersionRange {
    <#
    .SYNOPSIS
    Whether a version lies in a NuGet version range: "[1.0, 2.0)", "(, 2.0)", "[1.0]", or "1.0",
    which means 1.0 or later.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [version] $Version,

        [Parameter(Mandatory)]
        [string] $Range
    )

    $text = $Range.Trim()
    if ($text -notmatch '^[\[\(]') {
        return $Version -ge (ConvertTo-PackageVersion -Text $text).Version
    }
    if ($text -notmatch '^([\[\(])\s*([^,\]\)]*?)\s*(?:,\s*([^\]\)]*?)\s*)?([\]\)])$') {
        throw "'$Range' is not a NuGet version range."
    }
    $minInclusive = $Matches[1] -eq '['
    $maxInclusive = $Matches[4] -eq ']'
    $lower = $Matches[2]
    $upper = if ($text.Contains(',')) { $Matches[3] } else { $lower }

    if ($lower) {
        $floor = (ConvertTo-PackageVersion -Text $lower).Version
        if ($Version -lt $floor -or (-not $minInclusive -and $Version -eq $floor)) { return $false }
    }
    if ($upper) {
        $ceiling = (ConvertTo-PackageVersion -Text $upper).Version
        if ($Version -gt $ceiling -or (-not $maxInclusive -and $Version -eq $ceiling)) { return $false }
    }
    return $true
}

function Get-DotNetLineRule {
    <#
    .SYNOPSIS
    The .NET release line rule a package id falls under, or $null for a third-party package.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [string] $Id
    )

    foreach ($rule in $DotNetLine) {
        if ($Id -like $rule.Pattern) { return $rule }
    }
    return $null
}

function Get-ListedVersion {
    <#
    .SYNOPSIS
    Every listed, parseable version of a package, from its registration.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)]
        [string] $Registrations,

        [Parameter(Mandatory)]
        [string] $Id
    )

    $index = Get-Json -Location (Join-Location -Base $Registrations -Child "$($Id.ToLowerInvariant())/index.json")
    $versions = foreach ($page in @($index['items'])) {
        # A large registration lists its pages without their entries; each page is then read on its own.
        $leaves = if ($page.ContainsKey('items') -and $page['items']) {
            $page['items']
        } else {
            (Get-Json -Location $page['@id'])['items']
        }
        foreach ($leaf in @($leaves)) {
            $entry = $leaf['catalogEntry']
            if ($entry.ContainsKey('listed') -and -not $entry['listed']) { continue }
            $parsed = ConvertTo-PackageVersion -Text $entry['version']
            if ($parsed) { $parsed }
        }
    }
    return @($versions)
}

function Get-Target {
    <#
    .SYNOPSIS
    What the rules allow for one package or tool: the version to move to (or $null), and the newest
    stable version of a newer major that the rules leave for a decision (or $null).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $Id,

        [Parameter(Mandatory)]
        [string] $Current,

        [Parameter(Mandatory)]
        [int] $FrameworkMajor,

        [Parameter(Mandatory)]
        [string] $Registrations
    )

    $currentVersion = ConvertTo-PackageVersion -Text $Current
    if (-not $currentVersion) { throw "$Id is pinned at '$Current', which is not a version this script reads." }

    $rule = Get-DotNetLineRule -Id $Id
    $major = if ($rule) { $FrameworkMajor } else { $currentVersion.Version.Major }
    $stable = @(Get-ListedVersion -Registrations $Registrations -Id $Id | Where-Object { -not $_.Prerelease })

    $allowed = $stable | Where-Object { $_.Version.Major -eq $major } | Sort-Object -Property Version |
        Select-Object -Last 1
    $to = if ($allowed -and $allowed.Version -gt $currentVersion.Version) { $allowed.Text } else { $null }

    # A newer major of a .NET line package is the next .NET release, which ADR 0120 moves to on its
    # own schedule; only a third-party package's newer major is reported.
    $newMajor = $null
    if (-not $rule) {
        $newer = $stable | Where-Object { $_.Version.Major -gt $major } | Sort-Object -Property Version |
            Select-Object -Last 1
        if ($newer) { $newMajor = $newer.Text }
    }

    return [pscustomobject]@{
        Id                  = $Id
        Current             = $Current
        To                  = $to
        NewMajor            = $newMajor
        DotNetLine          = [bool] $rule
        ServicedWithRuntime = [bool] ($rule -and $rule.ServicedWithRuntime)
    }
}

function Get-LockFile {
    <#
    .SYNOPSIS
    Every packages.lock.json of the repository, outside build output.
    #>
    [CmdletBinding()]
    [OutputType([IO.FileInfo[]])]
    param(
        [Parameter(Mandatory)]
        [string] $Root
    )

    $skip = '[\\/](\.git|artifacts|bin|obj|node_modules)[\\/]'
    return @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter 'packages.lock.json' |
            Where-Object { $_.FullName.Substring($Root.Length) -notmatch $skip } |
            Sort-Object -Property FullName)
}

function Get-Vulnerability {
    <#
    .SYNOPSIS
    The known vulnerabilities of the given packages, from the source's vulnerability database.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)]
        [string] $Database,

        # Each with Id and Version.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Package
    )

    $advisories = @{}
    $files = Get-Json -Location $Database
    foreach ($file in $files) {
        $data = Get-Json -Location $file['@id']
        foreach ($id in $data.Keys) {
            $key = $id.ToLowerInvariant()
            if (-not $advisories.ContainsKey($key)) { $advisories[$key] = [Collections.Generic.List[object]]::new() }
            foreach ($advisory in @($data[$id])) { $advisories[$key].Add($advisory) }
        }
    }

    $found = foreach ($item in $Package) {
        $key = $item.Id.ToLowerInvariant()
        if (-not $advisories.ContainsKey($key)) { continue }
        $version = (ConvertTo-PackageVersion -Text $item.Version).Version
        foreach ($advisory in $advisories[$key]) {
            if (Test-InVersionRange -Version $version -Range $advisory['versions']) {
                $severity = [int] $advisory['severity']
                [pscustomobject]@{
                    Id       = $item.Id
                    Version  = $item.Version
                    Severity = if ($severity -lt $severities.Count) { $severities[$severity] } else { "$severity" }
                    Url      = $advisory['url']
                }
            }
        }
    }
    return @($found)
}

$RepositoryPath = (Resolve-Path -LiteralPath $RepositoryPath).Path
$propsPath = Join-Path $RepositoryPath 'Directory.Packages.props'
$toolsPath = Join-Path $RepositoryPath '.config/dotnet-tools.json'
$buildPropsPath = Join-Path $RepositoryPath 'Directory.Build.props'
$globalJsonPath = Join-Path $RepositoryPath 'global.json'

# The .NET line's major comes from the target framework, never from a number written here.
$buildProps = Get-Content -LiteralPath $buildPropsPath -Raw
if ($buildProps -notmatch '<TargetFramework>net(\d+)\.\d+') {
    throw "Directory.Build.props names no <TargetFramework> of the form net<major>.<minor>."
}
$frameworkMajor = [int] $Matches[1]

# Lock files regenerated with another SDK than CI's can differ from what CI restores, so the upgrade
# refuses to start on a mismatch rather than install an SDK of its own: installing one would download
# and run an unverified SDK, which the pinned one in a folder of its own (-DotNet) avoids.
if (-not $Check) {
    $pinnedSdk = (Get-Json -Location $globalJsonPath)['sdk']['version']
    Push-Location -LiteralPath $RepositoryPath
    try {
        $sdk = (& $DotNet --version | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw "'$DotNet --version' failed (exit code $LASTEXITCODE)." }
    } finally {
        Pop-Location
    }
    if ($sdk -ne $pinnedSdk) {
        $message = @(
            "dotnet --version reports SDK $sdk here, but global.json pins $pinnedSdk."
            'A lock file regenerated with another SDK can differ from what CI restores (NU1004),'
            'so nothing was changed.'
            "Install SDK $pinnedSdk into a folder of its own and pass that folder's dotnet as -DotNet."
        ) -join ' '
        throw $message
    }
}

$index = Get-Json -Location $Source
$resources = @($index['resources'])
$registrations = ($resources | Where-Object { $_['@type'] -eq 'RegistrationsBaseUrl/3.6.0' } | Select-Object -First 1)
$vulnerabilities = ($resources | Where-Object { $_['@type'] -eq 'VulnerabilityInfo/6.7.0' } | Select-Object -First 1)
if (-not $registrations -or -not $vulnerabilities) {
    throw "The service index $Source names no RegistrationsBaseUrl/3.6.0 or no VulnerabilityInfo/6.7.0 resource."
}

# What is pinned now.
$pinned = [Collections.Generic.List[object]]::new()
foreach ($node in ([xml] (Get-Content -LiteralPath $propsPath -Raw)).SelectNodes('//PackageVersion')) {
    $pinned.Add([pscustomobject]@{ Id = $node.Include; Version = $node.Version; File = 'Directory.Packages.props' })
}
$tools = (Get-Json -Location $toolsPath)['tools']
foreach ($tool in $tools.Keys) {
    $pinned.Add([pscustomobject]@{ Id = $tool; Version = $tools[$tool]['version']; File = '.config/dotnet-tools.json' })
}

Write-Host "Target framework major: $frameworkMajor. Checking $($pinned.Count) packages and tools against $Source."
$targets = foreach ($item in $pinned) {
    $target = Get-Target -Id $item.Id -Current $item.Version -FrameworkMajor $frameworkMajor `
        -Registrations $registrations['@id']
    $target | Add-Member -NotePropertyName File -NotePropertyValue $item.File -PassThru
}
$changes = @($targets | Where-Object { $_.To })
$newMajors = @($targets | Where-Object { $_.NewMajor })

if (-not $Check -and $changes.Count -gt 0) {
    $props = [IO.File]::ReadAllText($propsPath)
    $toolsText = [IO.File]::ReadAllText($toolsPath)
    foreach ($change in $changes) {
        $id = [regex]::Escape($change.Id)
        if ($change.File -eq 'Directory.Packages.props') {
            $props = [regex]::Replace($props, "(<PackageVersion\s+Include=""$id""\s+Version="")[^""]+("")",
                "`${1}$($change.To)`${2}", 'IgnoreCase')
        } else {
            $toolsText = [regex]::Replace($toolsText, "(""$id""\s*:\s*\{[^}]*?""version""\s*:\s*"")[^""]+("")",
                "`${1}$($change.To)`${2}", 'IgnoreCase')
        }
    }
    [IO.File]::WriteAllText($propsPath, $props)
    [IO.File]::WriteAllText($toolsPath, $toolsText)

    # Every project's lock file, with the pinned SDK checked above. Not locked: this is the one
    # restore that is meant to rewrite them.
    Push-Location -LiteralPath $RepositoryPath
    try {
        foreach ($lockFile in Get-LockFile -Root $RepositoryPath) {
            $folder = $lockFile.DirectoryName
            $project = @(Get-ChildItem -LiteralPath $folder -File -Filter '*.csproj')
            if ($project.Count -eq 0) {
                # A file-based program (build/DatabaseFootprint) keeps its lock file beside its .cs file.
                $project = @(Get-ChildItem -LiteralPath $folder -File -Filter '*.cs')
            }
            if ($project.Count -ne 1) {
                throw "$($lockFile.FullName) has no single project or program beside it to restore."
            }
            Write-Host "Restoring $($project[0].FullName.Substring($RepositoryPath.Length + 1))"
            & $DotNet restore $project[0].FullName --force-evaluate '-p:RestoreLockedMode=false'
            if ($LASTEXITCODE -ne 0) { throw "The restore of $($project[0].Name) failed (exit code $LASTEXITCODE)." }
        }
    } finally {
        Pop-Location
    }
}

# Every package a lock file holds, direct and transitive, and every tool, at the version it is at now.
$locked = @{}
foreach ($lockFile in Get-LockFile -Root $RepositoryPath) {
    $lock = Get-Json -Location $lockFile.FullName
    foreach ($framework in $lock['dependencies'].Values) {
        foreach ($id in $framework.Keys) {
            $entry = $framework[$id]
            if ($entry['type'] -eq 'Project' -or -not $entry['resolved']) { continue }
            $version = $entry['resolved']
            $locked["$($id.ToLowerInvariant())/$version"] = [pscustomobject]@{ Id = $id; Version = $version }
        }
    }
}
$toolsNow = (Get-Json -Location $toolsPath)['tools']
foreach ($tool in $toolsNow.Keys) {
    $version = $toolsNow[$tool]['version']
    $locked["$($tool.ToLowerInvariant())/$version"] = [pscustomobject]@{ Id = $tool; Version = $version }
}
$vulnerable = @(Get-Vulnerability -Database $vulnerabilities['@id'] -Package @($locked.Values))

# The report.
$verb = if ($Check) { 'Outdated' } else { 'Upgraded' }
if ($changes.Count -gt 0) {
    Write-Host "$verb ($($changes.Count)):"
    foreach ($change in $changes) {
        Write-Host "  $($change.Id) $($change.Current) -> $($change.To)  ($($change.File))"
    }
} else {
    Write-Host 'Every package and tool is at the newest version the rules allow.'
}

if ($newMajors.Count -gt 0) {
    Write-Host "A newer major version, left for a pull request and a decision of its own ($($newMajors.Count)):"
    foreach ($item in $newMajors) { Write-Host "  $($item.Id) $($item.Current), newest $($item.NewMajor)" }
}

$runtimeMoved = @($changes | Where-Object { $_.ServicedWithRuntime })
if ($runtimeMoved.Count -gt 0) {
    foreach ($group in $runtimeMoved | Group-Object -Property To) {
        Write-Host "The .NET runtime packages moved to $($group.Name): $(@($group.Group.Id) -join ', ')."
    }
    Write-Host '  The runtime the installer requires, and the lab hosting bundle, may need the same bump.'
}

if (@($changes | Where-Object { $_.Id -like 'wix' -or $_.Id -like 'WixToolset.*' }).Count -gt 0) {
    Write-Host 'WiX moved. Its extensions are pinned at the toolset''s version, with their SHA-256, in'
    Write-Host '  .forgejo/workflows/build.yml and build/Build-Installer.ps1: move them with it.'
}

if ($vulnerable.Count -gt 0) {
    Write-Host "Known vulnerable ($($vulnerable.Count)):"
    foreach ($item in $vulnerable) { Write-Host "  $($item.Id) $($item.Version): $($item.Severity), $($item.Url)" }
} else {
    Write-Host 'No package in a lock file and no tool is known to be vulnerable.'
}

[pscustomobject]@{
    Changes         = $changes
    NewMajors       = $newMajors
    RuntimeMoved    = $runtimeMoved
    Vulnerabilities = $vulnerable
}

if ($Check -and ($changes.Count -gt 0 -or $vulnerable.Count -gt 0)) {
    $reasons = @()
    if ($changes.Count -gt 0) { $reasons += "$($changes.Count) outdated" }
    if ($vulnerable.Count -gt 0) { $reasons += "$($vulnerable.Count) known vulnerable" }
    $advice = 'Run build/Update-Packages.ps1 and merge the upgrade before the release.'
    throw "Packages are not current: $($reasons -join ', '). $advice"
}
