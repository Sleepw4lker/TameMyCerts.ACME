#Requires -Version 7.6
<#
.SYNOPSIS
    Publishes what the installer carries, the ACME Server and the deployment tool, into one folder.

.DESCRIPTION
    The one statement of how the installer's payload is published: which projects, and with which
    arguments. build/Build-Installer.ps1 publishes the staging folder through it, and
    build/Update-Sbom.ps1 publishes the folder whose packages the Software Bill of Materials lists,
    so the licence check (ADR 0074) covers the package set that ships. Neither publishes on its own;
    build/Publish-InstallerPayload.Tests.ps1 fails if any script but this one runs dotnet publish.

    The product runs on 64-bit Windows Server only, on a shared .NET runtime the installer's launch
    condition checks for, so the payload is published for win-x64 and framework-dependent: no Linux,
    macOS, arm64 or x86 runtime folders, no copy of the runtime (ADR 0067). Symbols and IntelliSense
    documentation are build outputs, not part of what an administrator installs, and an
    administrator who audits the installation folder should find only what runs.

    The deployment tool goes into the same folder as the ACME Server, because the installer's custom
    actions invoke it from the installation location and an administrator repairing a deployment
    runs it from there too.

.EXAMPLE
    ./build/Publish-InstallerPayload.ps1 -Output ./artifacts/installer/staging

    Publishes a Release payload into the staging folder.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    # The folder to publish into. It is not emptied first; the caller decides what it holds.
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $Output,

    # The build configuration to publish.
    [string] $Configuration = 'Release',

    # The fourth field of the assemblies' FileVersion. The first three come from the git tags
    # (Directory.Build.props).
    [int] $BuildNumber = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot

$publishArguments = @(
    '--configuration', $Configuration
    '--runtime', 'win-x64'
    '--self-contained', 'false'
    '--output', $Output
    '--nologo'
    "-p:BuildNumber=$BuildNumber"
    '-p:DebugType=none'
    '-p:PublishDocumentationFiles=false'
)

$projects = [ordered]@{
    'TameMyCerts.Acme.Server'     = 'the ACME Server'
    'TameMyCerts.Acme.Deployment' = 'the deployment tool'
}

foreach ($name in $projects.Keys) {
    Write-Host "Publishing $($projects[$name])..." -ForegroundColor Cyan
    dotnet publish (Join-Path $repository "src/$name/$name.csproj") @publishArguments
    if ($LASTEXITCODE -ne 0) { throw "Publishing $($projects[$name]) failed." }
}
