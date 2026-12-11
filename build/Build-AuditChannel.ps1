#Requires -Version 7.6
<#
.SYNOPSIS
    Regenerates the audit channel's committed manifest and resource library from the ACME Server's
    own provider.

.DESCRIPTION
    ADR 0023: Audit Events go to a manifest-based channel, and the manifest and its compiled
    resource library are committed rather than built, because building them needs the Windows SDK
    and `git clone && dotnet test` must work without it. Run this after changing AuditEventSource;
    a test fails until the committed manifest matches what the provider generates.

    Steps: the tool generates the manifest from the provider; mc.exe compiles it to a resource
    script and the binary templates; rc.exe compiles those to a .res; the .NET SDK's C# compiler
    wraps the .res in a resource-only library, which is a PE file the Event Log service loads as
    data. No native linker is needed.

    Needs the Windows 10/11 SDK (mc.exe and rc.exe) and the .NET SDK.

#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    # The build configuration the tool is built in.
    [string] $Configuration = 'Release'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot
$tool = Join-Path $PSScriptRoot 'AuditChannel/AuditChannelTool/AuditChannelTool.csproj'
$target = Join-Path $repository 'src/TameMyCerts.Acme.Server/AuditChannel'
$baseName = 'TameMyCerts.Acme.AuditChannel'
$work = Join-Path $repository "artifacts/audit-channel"

function Find-SdkTool {
    <#
    .SYNOPSIS
    Returns the path of a tool from the newest installed Windows SDK.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        # The tool's file name, such as mc.exe.
        [Parameter(Mandatory)]
        [string] $Name
    )

    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
    $candidates = Get-ChildItem $kits -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
        Sort-Object { [version] $_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName "x64/$Name" } |
        Where-Object { Test-Path $_ }
    if (-not $candidates) { throw "$Name was not found under $kits. Install the Windows SDK." }
    $candidates | Select-Object -First 1
}

function Find-Csc {
    <#
    .SYNOPSIS
    Returns the path of the C# compiler that ships with the newest installed .NET SDK.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $sdk = (dotnet --list-sdks | Select-Object -Last 1) -replace '^\S+\s+\[(.+)\]$', '$1'
    $version = (dotnet --list-sdks | Select-Object -Last 1) -replace '^(\S+)\s+.*$', '$1'
    $csc = Join-Path $sdk "$version/Roslyn/bincore/csc.dll"
    if (-not (Test-Path $csc)) { throw "csc.dll was not found at $csc." }
    $csc
}

function Find-ReferenceAssembly {
    <#
    .SYNOPSIS
    Returns the path of System.Runtime.dll from the newest installed .NET reference pack.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $packs = Join-Path (Split-Path (Get-Command dotnet).Source) 'packs/Microsoft.NETCore.App.Ref'
    $newest = Get-ChildItem $packs -Directory | Sort-Object { [version] $_.Name } -Descending | Select-Object -First 1
    $reference = Get-ChildItem (Join-Path $newest.FullName 'ref') -Directory | Select-Object -Last 1
    Join-Path $reference.FullName 'System.Runtime.dll'
}

$mc = Find-SdkTool -Name 'mc.exe'
$rc = Find-SdkTool -Name 'rc.exe'
$csc = Find-Csc
$reference = Find-ReferenceAssembly

if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $work, $target | Out-Null

Write-Host 'Generating the manifest from AuditEventSource...' -ForegroundColor Cyan
$manifest = Join-Path $work "$baseName.man"
dotnet run --project $tool --configuration $Configuration -- manifest $manifest
if ($LASTEXITCODE -ne 0) { throw 'Generating the manifest failed.' }

Push-Location $work
try {
    Write-Host 'Compiling the manifest (mc.exe)...' -ForegroundColor Cyan
    & $mc -um $manifest
    if ($LASTEXITCODE -ne 0) { throw 'mc.exe failed.' }

    Write-Host 'Compiling the resources (rc.exe)...' -ForegroundColor Cyan
    & $rc /nologo "$baseName.rc"
    if ($LASTEXITCODE -ne 0) { throw 'rc.exe failed.' }

    Write-Host 'Wrapping the resources in a library (csc)...' -ForegroundColor Cyan
    Set-Content -Path 'empty.cs' -Value ''
    $cscArguments = @(
        '/nologo', '/noconfig', '/nostdlib', '/target:library', '/deterministic+'
        "/win32res:$baseName.res", "/out:$baseName.dll", "/r:$reference", 'empty.cs'
    )
    dotnet $csc @cscArguments
    if ($LASTEXITCODE -ne 0) { throw 'csc failed.' }
} finally {
    Pop-Location
}

Copy-Item $manifest (Join-Path $target "$baseName.man") -Force
Copy-Item (Join-Path $work "$baseName.dll") (Join-Path $target "$baseName.dll") -Force

Write-Host "Committed artifacts updated under ${target}:" -ForegroundColor Green
Get-ChildItem $target | ForEach-Object { Write-Host "  $($_.Name)  $($_.Length) bytes" }
