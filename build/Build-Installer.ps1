#Requires -Version 7.6
<#
.SYNOPSIS
    Builds the ACME Server's Windows Installer package.

.DESCRIPTION
    Publishes the ACME Server and the deployment tool into one folder through
    build/Publish-InstallerPayload.ps1, generates the file list from what is actually there, builds
    the installer's own custom action library, and runs the pinned WiX Toolset over
    src/TameMyCerts.Acme.Installer.

    The custom action library (src/TameMyCerts.Acme.Installer.CustomActions, issue 1323) is built for
    the .NET Framework and packed by WiX's DTF into TameMyCerts.Acme.Installer.CustomActions.CA.dll,
    which goes into its own folder beside the staging folder: the package embeds it and installs
    nothing of it, so it is not part of the file list.

    The file list is generated rather than committed. A hand-written one is a second statement of
    what the application consists of, and the failure mode is a file added to the application and
    left out of every deployment — which surfaces as a missing assembly at startup on somebody
    else's machine. Component identifiers are derived from the file's path so that they are stable
    across builds: the upgrade removes the old product only after the new one is installed, and that
    only works while a file's component keeps its identity.

    WiX is pinned by .config/dotnet-tools.json; `dotnet tool restore` installs it, and
    `dotnet wix extension add WixToolset.Iis.wixext/5.0.2`,
    `dotnet wix extension add WixToolset.Util.wixext/5.0.2` and
    `dotnet wix extension add WixToolset.Netfx.wixext/5.0.2` add the three extensions it needs: the
    second is what puts the deployment tool's output into the uninstall's log (ADR 0073), the third
    checks that the host has the ASP.NET Core 10 runtime. Run the adds in the repository's root,
    without -g: they then go into .wix/extensions in the checkout (ignored by git), and nothing is
    left in the user's profile. wix build looks for an extension first in .wix/extensions under its
    working directory, then in the user's and the machine's caches, so this script runs it from the
    repository's root; an extension added with -g is still found.

    The build is two phases because signing has to happen between them (ADR 0031). `dotnet publish`
    builds and copies from obj/, so a file signed anywhere but the staging folder is overwritten,
    and `wix build` reads the staging folder in one go. CI runs Stage, signs what was staged and the
    custom action library, runs Package, and signs the package. Nothing here signs: a local build is
    unsigned.

#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    # The build configuration to publish.
    [string] $Configuration = 'Release',

    # Stage publishes into the staging folder and generates the file list. Package builds the .msi
    # from a staging folder an earlier Stage left behind. All, the default, does both.
    [ValidateSet('All', 'Stage', 'Package')]
    [string] $Phase = 'All',

    # The fourth field of the assemblies' FileVersion; CI passes its run number. The first three come
    # from the git tags (Directory.Build.props).
    [int] $BuildNumber = 0,

    # The package version, as four numbers. Defaults to the FileVersion of the staged ACME Server, so
    # the package and the assemblies it carries agree. The Windows Installer compares the first three
    # when it decides what an upgrade is, so a fourth-part-only change does not upgrade anything.
    [string] $Version,

    # Where to write the .msi. Give one when building a second version alongside the first, which is
    # what the installer's Pester tests need to exercise an upgrade and a blocked downgrade.
    [string] $Package
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot
$staging = Join-Path $repository 'artifacts/installer/staging'
$output = Join-Path $repository 'artifacts/installer'
$installer = Join-Path $repository 'src/TameMyCerts.Acme.Installer'
$generated = Join-Path $output 'Files.wxs'
$customActions = Join-Path $output 'customactions'
$customActionLibrary = Join-Path $customActions 'TameMyCerts.Acme.Installer.CustomActions.CA.dll'
if (-not $Package) { $Package = Join-Path $output 'TameMyCerts.Acme.Server.msi' }
# Resolved against the caller's location: wix build runs from the repository's root.
$Package = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Package)

if ($Phase -ne 'Package') {
    if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $staging | Out-Null

    # How the payload is published, and which projects make it, is stated once, in a script the
    # Software Bill of Materials publishes through too, so that the two cover the same packages.
    $payload = @{ Output = $staging; Configuration = $Configuration; BuildNumber = $BuildNumber }
    & (Join-Path $PSScriptRoot 'Publish-InstallerPayload.ps1') @payload

    foreach ($required in 'TameMyCerts.Acme.Server.dll', 'web.config', 'appsettings.json',
        'TameMyCerts.Acme.Deployment.exe',
        'TameMyCerts.Acme.AuditChannel.man', 'TameMyCerts.Acme.AuditChannel.dll') {
        if (-not (Test-Path (Join-Path $staging $required))) {
            throw "$required is missing from the published output, " +
            'so the package would install a deployment without it.'
        }
    }

    # The request limits IIS enforces in front of the ACME Server (ADR 0056) travel in web.config,
    # which the Web SDK completes at publish. That the transform left them in place is asserted
    # rather than trusted: a package without them would deploy with no cap but the platform's.
    $webConfig = [xml] (Get-Content (Join-Path $staging 'web.config') -Raw)
    $requestFiltering = $webConfig.SelectSingleNode('//system.webServer/security/requestFiltering')
    $requestLimits = $webConfig.SelectSingleNode('//system.webServer/security/requestFiltering/requestLimits')
    $poweredBy = "//system.webServer/httpProtocol/customHeaders/remove[@name='X-Powered-By']"
    $expected = @(
        @{ Element = $requestFiltering; Attribute = 'removeServerHeader'; Value = 'true' }
        # A Profile whose name holds a plus sign is refused with 404.11 without it (#1319).
        @{ Element = $requestFiltering; Attribute = 'allowDoubleEscaping'; Value = 'true' }
        @{ Element = $requestLimits; Attribute = 'maxAllowedContentLength'; Value = '131072' }
        @{ Element = $requestLimits; Attribute = 'maxUrl'; Value = '1024' }
        @{ Element = $requestLimits; Attribute = 'maxQueryString'; Value = '256' }
    )
    foreach ($setting in $expected) {
        if (-not $setting.Element -or $setting.Element.GetAttribute($setting.Attribute) -ne $setting.Value) {
            throw "The published web.config does not set $($setting.Attribute) to $($setting.Value), " +
            'so the package would deploy without the request limits IIS is meant to enforce.'
        }
    }
    if (-not $webConfig.SelectSingleNode($poweredBy)) {
        throw 'The published web.config does not remove the X-Powered-By header.'
    }

    # A failed start is answered with the bare status, never with the ASP.NET Core Module's page,
    # which carries the exception in the Development environment (ADR 0114). The transform adds
    # the process attributes to this element, so the setting is asserted as it is published.
    $aspNetCore = $webConfig.SelectSingleNode('//system.webServer/aspNetCore')
    if (-not $aspNetCore -or $aspNetCore.GetAttribute('disableStartUpErrorPage') -ne 'true') {
        throw 'The published web.config does not set disableStartUpErrorPage to true, ' +
        'so a failed start could be answered with the exception that stopped it.'
    }

    # The environment overlay is the installer's to write (ADR 0029). One left behind by a developer's
    # own run would be installed as though it were part of the product.
    Remove-Item (Join-Path $staging 'appsettings.Production.json') -Force -ErrorAction SilentlyContinue

    # The licence texts the product's own licence and its redistributed components require (ADR 0074):
    # the product's LICENSE and NOTICE, the full text of each third-party licence that is not
    # Apache-2.0 (build/Test-Licences.ps1 fails when a licence family in the Software Bill of
    # Materials has none), and the third-party notices the MIT-licensed packages carry, unmodified.
    # They are copied into the staging folder so that the generated file list
    # installs them next to the application, where an administrator who audits it finds them.
    Copy-Item -LiteralPath (Join-Path $repository 'LICENSE'), (Join-Path $repository 'NOTICE') -Destination $staging
    $licenceTexts = Join-Path $installer 'ThirdPartyLicences'
    Copy-Item -LiteralPath $licenceTexts -Destination (Join-Path $staging 'ThirdPartyLicences') -Recurse
    foreach ($required in 'LICENSE', 'NOTICE',
        'ThirdPartyLicences/MIT.txt',
        'ThirdPartyLicences/THIRD-PARTY-NOTICES-dotnet-10.0.txt',
        'ThirdPartyLicences/WiX-Toolset-MS-RL.txt',
        'ThirdPartyLicences/Microsoft.Data.SqlClient.SNI.runtime-8.0.0.txt') {
        if (-not (Test-Path (Join-Path $staging $required))) {
            throw "$required is missing from the staging folder, so the package would redistribute " +
            'third-party software without its licence text.'
        }
    }

    Write-Host 'Generating the file list...' -ForegroundColor Cyan

    # The audit channel's two files are declared in Package.wxs instead, as permanent components in a
    # folder of the version's own: the registration outlives an uninstall (ADR 0023) and names the
    # resource library, so removing the library would leave the retained events in place and
    # unrenderable.
    $declaredInPackage = 'TameMyCerts.Acme.AuditChannel.man', 'TameMyCerts.Acme.AuditChannel.dll'

    $files = Get-ChildItem $staging -Recurse -File |
        Where-Object { $_.Name -notin $declaredInPackage } |
        Sort-Object FullName
    if (-not $files) { throw 'The published output is empty.' }

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('<?xml version="1.0" encoding="utf-8"?>')
    $lines.Add('<!-- Generated by build/Build-Installer.ps1 from the published output. Do not edit. -->')
    $lines.Add('<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">')
    $lines.Add('  <Fragment>')
    $lines.Add('    <ComponentGroup Id="PublishedFiles">')

    function Get-Identifier {
        <#
        .SYNOPSIS
        Returns a stable Windows Installer identifier for a path in the staging folder.

        .DESCRIPTION
        A Windows Installer identifier is letters, digits, underscores and full stops. Everything else
        becomes an underscore, and the path's own hash is appended so that two different paths cannot
        collapse onto one identifier, and so that the identifier is the same in every build.
        #>
        [CmdletBinding()]
        [OutputType([string])]
        param(
            # The file's path relative to the staging folder.
            [Parameter(Mandatory)]
            [string] $Path
        )

        $safe = ($Path -replace '[^A-Za-z0-9.]', '_')
        $bytes = [Text.Encoding]::UTF8.GetBytes($Path.ToLowerInvariant())
        $digest = [Security.Cryptography.SHA256]::HashData($bytes)
        $hash = [BitConverter]::ToString($digest).Replace('-', '').Substring(0, 8)

        if ($safe.Length -gt 40) { $safe = $safe.Substring($safe.Length - 40) }

        "f_$($safe)_$hash"
    }

    function ConvertTo-XmlAttributeValue {
        <#
        .SYNOPSIS
        Escapes text for use inside a double-quoted XML attribute.
        #>
        [CmdletBinding()]
        [OutputType([string])]
        param(
            # The text to escape.
            [Parameter(Mandatory)]
            [string] $Value
        )

        $Value.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
    }

    # The product's two configuration files are replaced on every upgrade, whatever a deployment did
    # to them (docs/operations/configuration.md): the deployment's settings have a file of their own,
    # and a product file a release cannot update is a trap. The Windows Installer keeps a
    # nonversioned file it finds modified, as user data; a versioned file is installed over a
    # nonversioned one whatever its dates say. So each is declared with a version the file itself
    # does not carry, which is what the attribute exists for.
    $replacedOnUpgrade = 'web.config', 'appsettings.json'

    foreach ($file in $files) {
        $relative = [IO.Path]::GetRelativePath($staging, $file.FullName)
        $identifier = Get-Identifier -Path $relative
        $directory = [IO.Path]::GetRelativePath($staging, $file.DirectoryName)
        $source = ConvertTo-XmlAttributeValue -Value $file.FullName
        $version = ''
        if ($directory -eq '.' -and $file.Name -in $replacedOnUpgrade) {
            $version = ' DefaultVersion="65535.65535.65535.65535"'
        }

        # Component GUIDs are left to WiX, which derives a stable one from the file's path. An upgrade
        # installs the new product before removing the old one, and that is only safe while a file's
        # component keeps the identity it had.
        if ($directory -eq '.') {
            $lines.Add("      <Component Id=""$identifier"" Directory=""INSTALLFOLDER"">")
        } else {
            $subdirectory = ConvertTo-XmlAttributeValue -Value $directory
            $lines.Add(
                "      <Component Id=""$identifier"" Directory=""INSTALLFOLDER"" Subdirectory=""$subdirectory"">")
        }

        $lines.Add("        <File Id=""file_$identifier"" Source=""$source"" KeyPath=""yes""$version />")
        $lines.Add('      </Component>')
    }

    $lines.Add('    </ComponentGroup>')
    $lines.Add('  </Fragment>')
    $lines.Add('</Wix>')

    New-Item -ItemType Directory -Force -Path $output | Out-Null
    Set-Content -Path $generated -Value $lines -Encoding UTF8

    $directories = $files |
        ForEach-Object { [IO.Path]::GetRelativePath($staging, $_.DirectoryName) } |
        Sort-Object -Unique

    Write-Host "  $($files.Count) files in $($directories.Count) directories" -ForegroundColor DarkGray
}

if ($Phase -ne 'Package') {
    Write-Host 'Building the custom action library...' -ForegroundColor Cyan
    if (Test-Path $customActions) { Remove-Item $customActions -Recurse -Force }
    $name = 'TameMyCerts.Acme.Installer.CustomActions'
    $project = Join-Path $repository "src/$name/$name.csproj"
    dotnet build $project --configuration $Configuration --framework net472 --output $customActions `
        "-p:BuildNumber=$BuildNumber" --nologo
    if ($LASTEXITCODE -ne 0) { throw 'Building the custom action library failed.' }
    if (-not (Test-Path $customActionLibrary)) {
        throw "$customActionLibrary is missing, so the package could not check that IIS knows the ASP.NET Core Module."
    }
}

if ($Phase -eq 'Stage') {
    Write-Host "Staged $staging and $customActions" -ForegroundColor Green
    return
}

foreach ($required in $staging, $generated, $customActionLibrary) {
    if (-not (Test-Path $required)) {
        throw "$required is missing. Run this script with -Phase Stage (or -Phase All) first."
    }
}

if (-not $Version) {
    $Version = (Get-Item (Join-Path $staging 'TameMyCerts.Acme.Server.dll')).VersionInfo.FileVersion
}

if ($Version -notmatch '^\d+\.\d+\.\d+\.\d+$') {
    throw "Version must be four numbers, for example 1.0.0.0; it was '$Version'."
}

Write-Host "Building the package, version $Version..." -ForegroundColor Cyan
$wixArguments = @(
    '-arch', 'x64'
    '-define', "Version=$Version"
    '-define', "StagingDirectory=$staging"
    '-define', "CustomActionLibrary=$customActionLibrary"
    # WiX stays on 5.x: from v6 the binaries come under the Open Source Maintenance Fee's EULA, so
    # moving these versions or .config/dotnet-tools.json past 5.x, or accepting that EULA, needs the
    # maintainer's go-ahead (ADR 0090).
    '-ext', 'WixToolset.Iis.wixext/5.0.2'
    '-ext', 'WixToolset.Util.wixext/5.0.2'
    '-ext', 'WixToolset.Netfx.wixext/5.0.2'
    # WIX1103 warns that web.config and appsettings.json carry a declared version the files do not,
    # and that a repair will replace them because of it. That is the behaviour the declaration is
    # there for (see the file list above), so the warning says nothing a reader needs.
    '-sw1103'
    '-out', $Package
    (Join-Path $installer 'Package.wxs')
    $generated
)
# From the repository's root, where wix build finds the extensions added into the checkout.
Push-Location $repository
try {
    dotnet wix build @wixArguments
    if ($LASTEXITCODE -ne 0) { throw 'wix build failed.' }
} finally {
    Pop-Location
}

Write-Host "Built $Package" -ForegroundColor Green
