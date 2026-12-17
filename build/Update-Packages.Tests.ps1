#Requires -Version 7.6
<#
    The package upgrade's rules (build/Update-Packages.ps1, ADR 0126): which version each package
    and tool may move to, what is reported instead of applied, when it refuses to start, and what
    -Check fails on. Each test runs the script against a fixture repository and a fake NuGet source
    in the test drive, and a fake dotnet that records how it was called: nothing reaches nuget.org
    and no real restore runs. CI runs them in the conventions job beside the analyzer rules' tests.
#>
BeforeDiscovery {
    Set-StrictMode -Version Latest
}

BeforeAll {
    Set-StrictMode -Version Latest

    $script:Script = Join-Path $PSScriptRoot 'Update-Packages.ps1'

    function script:New-Fixture {
        <#
        .SYNOPSIS
        A repository, a fake NuGet source and a fake dotnet in the test drive. Returns the paths.
        #>
        [CmdletBinding()]
        [OutputType([hashtable])]
        param(
            # Package id to its pinned version in Directory.Packages.props.
            [hashtable] $Packages = @{},

            # Tool id to its pinned version in .config/dotnet-tools.json.
            [hashtable] $Tools = @{},

            # Package id to the versions the source lists. A version ending in '!' is unlisted.
            [hashtable] $Published = @{},

            # Package id to [version range, severity] pairs in the vulnerability database.
            [hashtable] $Advisories = @{},

            # Package id to the version the lock file resolves, transitive ones included.
            [hashtable] $Locked = @{},

            [string] $TargetFramework = 'net10.0-windows',

            [string] $PinnedSdk = '10.0.404',

            # What the fake dotnet reports as its SDK.
            [string] $InstalledSdk = '10.0.404'
        )

        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $repository = Join-Path $root 'repository'
        $source = Join-Path $root 'source'
        $folders = @(
            (Join-Path $repository '.config')
            (Join-Path $repository 'src/App')
            (Join-Path $source 'registrations')
            (Join-Path $source 'vulnerabilities')
        )
        $null = New-Item -ItemType Directory -Path $folders

        Set-Content -LiteralPath (Join-Path $repository 'Directory.Build.props') -Value @(
            '<Project>'
            '  <PropertyGroup>'
            "    <TargetFramework>$TargetFramework</TargetFramework>"
            '  </PropertyGroup>'
            '</Project>'
        )
        Set-Content -LiteralPath (Join-Path $repository 'global.json') -Value (
            @{ sdk = @{ version = $PinnedSdk; rollForward = 'latestFeature' } } | ConvertTo-Json)

        $lines = foreach ($id in $Packages.Keys | Sort-Object) {
            "    <PackageVersion Include=""$id"" Version=""$($Packages[$id])"" />"
        }
        Set-Content -LiteralPath (Join-Path $repository 'Directory.Packages.props') -Value @(
            '<Project>'
            '  <!-- A comment the upgrade keeps. -->'
            '  <ItemGroup>'
            $lines
            '  </ItemGroup>'
            '</Project>'
        )

        $manifest = [ordered]@{ version = 1; isRoot = $true; tools = [ordered]@{} }
        foreach ($id in $Tools.Keys | Sort-Object) {
            $manifest.tools[$id] = [ordered]@{ version = $Tools[$id]; commands = @($id); rollForward = $false }
        }
        $manifestPath = Join-Path $repository '.config/dotnet-tools.json'
        Set-Content -LiteralPath $manifestPath -Value ($manifest | ConvertTo-Json -Depth 5)

        $project = Join-Path $repository 'src/App/App.csproj'
        Set-Content -LiteralPath $project -Value '<Project Sdk="Microsoft.NET.Sdk" />'
        $dependencies = [ordered]@{ 'App.Library' = @{ type = 'Project' } }
        foreach ($id in $Locked.Keys | Sort-Object) {
            $dependencies[$id] = @{ type = 'Transitive'; resolved = $Locked[$id] }
        }
        $lock = @{ version = 2; dependencies = @{ 'net10.0-windows' = $dependencies } }
        $lockPath = Join-Path $repository 'src/App/packages.lock.json'
        Set-Content -LiteralPath $lockPath -Value ($lock | ConvertTo-Json -Depth 5)

        foreach ($id in $Published.Keys) {
            $leaves = foreach ($version in $Published[$id]) {
                $listed = -not $version.EndsWith('!')
                @{ catalogEntry = @{ version = $version.TrimEnd('!'); listed = $listed } }
            }
            $folder = Join-Path $source "registrations/$($id.ToLowerInvariant())"
            $null = New-Item -ItemType Directory -Path $folder
            $registration = @{ items = @(@{ '@id' = 'page'; items = @($leaves) }) }
            Set-Content -LiteralPath (Join-Path $folder 'index.json') -Value ($registration | ConvertTo-Json -Depth 6)
        }

        $database = @{}
        foreach ($id in $Advisories.Keys) {
            $database[$id.ToLowerInvariant()] = @(foreach ($pair in $Advisories[$id]) {
                    @{ versions = $pair[0]; severity = $pair[1]; url = "https://advisories.example/$id" }
                })
        }
        $base = Join-Path $source 'vulnerabilities/base.json'
        Set-Content -LiteralPath $base -Value ($database | ConvertTo-Json -Depth 5)
        $vulnerabilityIndex = Join-Path $source 'vulnerabilities/index.json'
        $files = @(@{ '@name' = 'base'; '@id' = $base })
        Set-Content -LiteralPath $vulnerabilityIndex -Value (ConvertTo-Json -InputObject $files)

        $serviceIndex = Join-Path $source 'index.json'
        Set-Content -LiteralPath $serviceIndex -Value (@{
                version   = '3.0.0'
                resources = @(
                    @{ '@type' = 'RegistrationsBaseUrl/3.6.0'; '@id' = (Join-Path $source 'registrations') }
                    @{ '@type' = 'VulnerabilityInfo/6.7.0'; '@id' = $vulnerabilityIndex }
                )
            } | ConvertTo-Json -Depth 4)

        # The fake dotnet: answers --version with the installed SDK, and records every call.
        $calls = Join-Path $root 'dotnet-calls.txt'
        $dotnet = Join-Path $root 'dotnet.ps1'
        Set-Content -LiteralPath $dotnet -Value @(
            "Add-Content -LiteralPath '$calls' -Value (`$args -join ' ')"
            "if (`$args[0] -eq '--version') { '$InstalledSdk' }"
            'exit 0'
        )

        return @{
            Repository = $repository
            Source     = $serviceIndex
            DotNet     = $dotnet
            Calls      = $calls
            Props      = Join-Path $repository 'Directory.Packages.props'
            Tools      = Join-Path $repository '.config/dotnet-tools.json'
        }
    }

    function script:Invoke-Update {
        <#
        .SYNOPSIS
        Runs the script against a fixture, quietly, and returns its result.
        #>
        [CmdletBinding()]
        [OutputType([pscustomobject])]
        param(
            [Parameter(Mandatory)]
            [hashtable] $Fixture,

            [switch] $Check
        )

        & $script:Script -Check:$Check -Source $Fixture.Source -DotNet $Fixture.DotNet `
            -RepositoryPath $Fixture.Repository 6> $null
    }

    function script:Get-PinnedVersion {
        <#
        .SYNOPSIS
        The version Directory.Packages.props pins a package at.
        #>
        [CmdletBinding()]
        [OutputType([string])]
        param(
            [Parameter(Mandatory)]
            [hashtable] $Fixture,

            [Parameter(Mandatory)]
            [string] $Id
        )

        $props = [xml] (Get-Content -LiteralPath $Fixture.Props -Raw)
        return $props.SelectSingleNode("//PackageVersion[@Include='$Id']").Version
    }

    function script:Get-ToolVersion {
        <#
        .SYNOPSIS
        The version the tool manifest pins a tool at.
        #>
        [CmdletBinding()]
        [OutputType([string])]
        param(
            [Parameter(Mandatory)]
            [hashtable] $Fixture,

            [Parameter(Mandatory)]
            [string] $Id
        )

        return (Get-Content -LiteralPath $Fixture.Tools -Raw | ConvertFrom-Json -AsHashtable).tools[$Id].version
    }
}

Describe 'The package upgrade' {
    It 'takes a newer patch of a third-party package and regenerates the lock file' {
        $fixture = New-Fixture -Packages @{ 'Third.Party' = '1.2.3' } -Published @{ 'Third.Party' = '1.2.3', '1.2.4' }

        $result = Invoke-Update -Fixture $fixture

        Get-PinnedVersion -Fixture $fixture -Id 'Third.Party' | Should -Be '1.2.4'
        @($result.Changes).Count | Should -Be 1
        $result.Changes[0].Current | Should -Be '1.2.3'
        $result.Changes[0].To | Should -Be '1.2.4'
        Get-Content -LiteralPath $fixture.Calls | Should -Contain (
            "restore $(Join-Path $fixture.Repository 'src/App/App.csproj') --force-evaluate -p:RestoreLockedMode=false")
        Get-Content -LiteralPath $fixture.Props -Raw | Should -Match 'A comment the upgrade keeps'
    }

    It 'takes the newest minor of the current major of a third-party tool' {
        $fixture = New-Fixture -Tools @{ 'some-tool' = '5.5.11' } -Published @{
            'some-tool' = '5.5.11', '5.5.12', '5.6.3'
        }

        $null = Invoke-Update -Fixture $fixture

        Get-ToolVersion -Fixture $fixture -Id 'some-tool' | Should -Be '5.6.3'
    }

    It 'reports a new major version of a third-party package and does not apply it' {
        $fixture = New-Fixture -Packages @{ 'Third.Party' = '7.1.2' } -Tools @{ 'wix' = '5.0.2' } -Published @{
            'Third.Party' = '7.1.2', '7.1.3', '8.0.0'
            'wix'         = '5.0.2', '6.0.0', '7.0.1'
        }

        $result = Invoke-Update -Fixture $fixture

        Get-PinnedVersion -Fixture $fixture -Id 'Third.Party' | Should -Be '7.1.3'
        Get-ToolVersion -Fixture $fixture -Id 'wix' | Should -Be '5.0.2'
        $reported = @($result.NewMajors | ForEach-Object { "$($_.Id) $($_.NewMajor)" })
        $reported | Should -Be @('Third.Party 8.0.0', 'wix 7.0.1')
    }

    It 'keeps a package on the .NET release line on the major version of the target framework' {
        $fixture = New-Fixture -Packages @{
            'System.Text.Example'                       = '10.0.15'
            'Microsoft.EntityFrameworkCore'             = '10.0.15'
            'Microsoft.Extensions.TimeProvider.Testing' = '10.10.0'
        } -Tools @{ 'dotnet-ef' = '10.0.15' } -Published @{
            'System.Text.Example'                       = '10.0.15', '10.0.16', '11.0.0'
            'Microsoft.EntityFrameworkCore'             = '10.0.15', '10.0.16', '11.0.0'
            'Microsoft.Extensions.TimeProvider.Testing' = '10.10.0', '10.11.1', '11.0.0'
            'dotnet-ef'                                 = '10.0.15', '10.0.16', '11.0.0'
        }

        $result = Invoke-Update -Fixture $fixture

        Get-PinnedVersion -Fixture $fixture -Id 'System.Text.Example' | Should -Be '10.0.16'
        Get-PinnedVersion -Fixture $fixture -Id 'Microsoft.EntityFrameworkCore' | Should -Be '10.0.16'
        Get-PinnedVersion -Fixture $fixture -Id 'Microsoft.Extensions.TimeProvider.Testing' | Should -Be '10.11.1'
        Get-ToolVersion -Fixture $fixture -Id 'dotnet-ef' | Should -Be '10.0.16'
        @($result.NewMajors).Count | Should -Be 0
    }

    It 'takes the .NET release line''s major from the target framework, not from the pinned version' {
        $fixture = New-Fixture -TargetFramework 'net12.0-windows' -Packages @{
            'System.Text.Example' = '10.0.15'
        } -Published @{
            'System.Text.Example' = '10.0.16', '11.0.4', '12.0.1', '13.0.0'
        }

        $null = Invoke-Update -Fixture $fixture

        Get-PinnedVersion -Fixture $fixture -Id 'System.Text.Example' | Should -Be '12.0.1'
    }

    It 'names the .NET runtime packages that moved, and not EF Core' {
        $fixture = New-Fixture -Packages @{
            'System.Text.Example'           = '10.0.15'
            'Microsoft.EntityFrameworkCore' = '10.0.15'
        } -Published @{
            'System.Text.Example'           = '10.0.16'
            'Microsoft.EntityFrameworkCore' = '10.0.16'
        }

        $result = Invoke-Update -Fixture $fixture

        @($result.RuntimeMoved.Id) | Should -Be @('System.Text.Example')
    }

    It 'ignores prerelease and unlisted versions' {
        $fixture = New-Fixture -Packages @{ 'Third.Party' = '1.2.3'; 'System.Text.Example' = '10.0.15' } -Published @{
            'Third.Party'         = '1.2.3', '1.2.4', '1.3.0-preview.1', '1.2.9!'
            'System.Text.Example' = '10.0.15', '10.0.16-rc.1.25451.107'
        }

        $result = Invoke-Update -Fixture $fixture

        Get-PinnedVersion -Fixture $fixture -Id 'Third.Party' | Should -Be '1.2.4'
        Get-PinnedVersion -Fixture $fixture -Id 'System.Text.Example' | Should -Be '10.0.15'
        @($result.Changes).Count | Should -Be 1
    }

    It 'refuses to start, and changes nothing, when the SDK is not the one global.json pins' {
        $fixture = New-Fixture -InstalledSdk '10.0.405' -Packages @{ 'Third.Party' = '1.2.3' } -Published @{
            'Third.Party' = '1.2.4'
        }
        $before = Get-Content -LiteralPath $fixture.Props -Raw

        { Invoke-Update -Fixture $fixture } | Should -Throw '*reports SDK 10.0.405*global.json pins 10.0.404*'

        Get-Content -LiteralPath $fixture.Props -Raw | Should -Be $before
        Get-Content -LiteralPath $fixture.Calls | Should -Be @('--version')
    }
}

Describe 'The package check' {
    It 'fails on an outdated package and changes nothing' {
        $fixture = New-Fixture -Packages @{ 'Third.Party' = '1.2.3' } -Tools @{ 'some-tool' = '1.0.0' } -Published @{
            'Third.Party' = '1.2.3', '1.2.4'
            'some-tool'   = '1.0.0'
        }
        $props = Get-Content -LiteralPath $fixture.Props -Raw
        $tools = Get-Content -LiteralPath $fixture.Tools -Raw
        $lock = Get-Content -LiteralPath (Join-Path $fixture.Repository 'src/App/packages.lock.json') -Raw

        { Invoke-Update -Fixture $fixture -Check } | Should -Throw '*1 outdated*'

        Get-Content -LiteralPath $fixture.Props -Raw | Should -Be $props
        Get-Content -LiteralPath $fixture.Tools -Raw | Should -Be $tools
        Get-Content -LiteralPath (Join-Path $fixture.Repository 'src/App/packages.lock.json') -Raw | Should -Be $lock
        Test-Path -LiteralPath $fixture.Calls | Should -BeFalse
    }

    It 'needs no particular SDK, since it restores nothing' {
        $fixture = New-Fixture -InstalledSdk '10.0.405' -Packages @{ 'Third.Party' = '1.2.3' } -Published @{
            'Third.Party' = '1.2.3'
        }

        $result = Invoke-Update -Fixture $fixture -Check

        @($result.Changes).Count | Should -Be 0
    }

    It 'passes with a new major version of a third-party package and lists it' {
        $fixture = New-Fixture -Packages @{ 'Third.Party' = '7.1.2' } -Published @{ 'Third.Party' = '7.1.2', '8.0.0' }

        $result = Invoke-Update -Fixture $fixture -Check

        @($result.Changes).Count | Should -Be 0
        @($result.NewMajors.Id) | Should -Be @('Third.Party')
    }

    It 'fails on a known vulnerable package that a lock file holds, transitive or not' {
        $fixture = New-Fixture -Packages @{ 'Third.Party' = '1.2.3' } -Published @{ 'Third.Party' = '1.2.3' } -Locked @{
            'Deep.Dependency' = '10.0.15'
            'Safe.Dependency' = '2.0.0'
        } -Advisories @{
            'Deep.Dependency' = @(, @('[10.0.0, 10.0.16)', 2))
            'Safe.Dependency' = @(, @('(, 2.0.0)', 3))
        }

        { Invoke-Update -Fixture $fixture -Check } | Should -Throw '*1 known vulnerable*'
    }

    It 'fails on a known vulnerable tool' {
        $fixture = New-Fixture -Tools @{ 'some-tool' = '1.0.0' } -Published @{ 'some-tool' = '1.0.0' } -Advisories @{
            'some-tool' = @(, @('[1.0.0]', 0))
        }

        { Invoke-Update -Fixture $fixture -Check } | Should -Throw '*1 known vulnerable*'
    }

    It 'passes when every package is current and none is known vulnerable' {
        $fixture = New-Fixture -Packages @{ 'Third.Party' = '1.2.4' } -Published @{
            'Third.Party' = '1.2.3', '1.2.4'
        } -Locked @{
            'Deep.Dependency' = '10.0.16'
        } -Advisories @{
            'Deep.Dependency' = @(, @('[10.0.0, 10.0.16)', 2))
        }

        $result = Invoke-Update -Fixture $fixture -Check

        @($result.Changes).Count | Should -Be 0
        @($result.Vulnerabilities).Count | Should -Be 0
    }
}
