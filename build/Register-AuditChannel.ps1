#Requires -Version 5.1
<#
.SYNOPSIS
    Registers (or removes) the ACME Server's audit channel and Admin channel from the committed
    manifest and resource library. Needs an elevated shell.

.DESCRIPTION
    ADR 0023: registration is an elevated install step, which the installer performs.
    This script does the same by hand, for a manual deployment, a developer machine, or the Pester
    test that writes an event and reads it back (tests/AuditChannel).

    Registration points the manifest's resource and message file at the given library, wherever it
    is, so the committed manifest's default path need not exist. The audit channel is then sized and
    set to overwrite as needed, since the defaults are far too small for an audit trail and a channel
    left on do-not-overwrite silently discards new events once full. The Admin channel is sized as the
    installer sizes it, 20 MB (ADR 0009).

    -Unregister removes the provider and both channels' registration. It is the deliberate act ADR 0023
    asks for; the installer's uninstall never does it. Export the channel first if you want to
    keep its events.

#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    # Where TameMyCerts.Acme.AuditChannel.man and .dll are. The committed copies under src/ by
    # default, or the build output or an installation folder.
    [string] $ArtifactDirectory,

    # The channel's maximum size. 256 MB by default: about 130,000 issuance events at 2 KB each.
    [long] $MaximumSizeBytes = 256MB,

    # Remove the registration instead.
    [switch] $Unregister
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Here rather than as the parameter's default: Windows PowerShell 5.1 leaves $PSScriptRoot empty there.
if (-not $ArtifactDirectory) {
    $ArtifactDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'src/TameMyCerts.Acme.Server/AuditChannel'
}

$principal = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Registering an Event Log manifest needs an elevated shell.'
}

$manifest = Join-Path (Resolve-Path $ArtifactDirectory) 'TameMyCerts.Acme.AuditChannel.man'
$library = Join-Path (Resolve-Path $ArtifactDirectory) 'TameMyCerts.Acme.AuditChannel.dll'
$channel = 'TameMyCerts-ACME/Operational'
$adminChannel = 'TameMyCerts-ACME/Admin'

if ($Unregister) {
    Write-Host "Removing the registration of $manifest..." -ForegroundColor Cyan
    wevtutil um $manifest
    if ($LASTEXITCODE -ne 0) { throw 'wevtutil um failed.' }
    Write-Host 'Removed.' -ForegroundColor Green
    return
}

foreach ($file in $manifest, $library) {
    if (-not (Test-Path $file)) {
        throw "$file is missing. Run build/Build-AuditChannel.ps1, " +
        'or point -ArtifactDirectory at the build output.'
    }
}

Write-Host "Registering $manifest with $library..." -ForegroundColor Cyan
wevtutil im $manifest "/rf:$library" "/mf:$library"
if ($LASTEXITCODE -ne 0) { throw 'wevtutil im failed.' }

Write-Host "Sizing $channel to $MaximumSizeBytes bytes, overwriting as needed..." -ForegroundColor Cyan
wevtutil sl $channel "/ms:$MaximumSizeBytes" /rt:false /ab:false /e:true
if ($LASTEXITCODE -ne 0) { throw 'wevtutil sl failed.' }

Write-Host "Sizing $adminChannel to 20 MB, overwriting as needed..." -ForegroundColor Cyan
wevtutil sl $adminChannel /ms:20971520 /rt:false /ab:false /e:true
if ($LASTEXITCODE -ne 0) { throw 'wevtutil sl failed for the Admin channel.' }

$where = "Event Viewer under Applications and Services Logs > $channel and $adminChannel"
Write-Host "Registered. Events appear in $where." -ForegroundColor Green
