#Requires -Version 7.6
<#
    The installer's payload is published in one place. build/Build-Installer.ps1 stages what ships
    and build/Update-Sbom.ps1 lists the packages the licence check reads (ADR 0074); if either
    published with arguments or projects of its own, the two could cover different package sets.
    CI runs these tests in the conventions job beside the analyzer rules' tests.
#>
BeforeDiscovery {
    Set-StrictMode -Version Latest
}

BeforeAll {
    Set-StrictMode -Version Latest

    $script:Repository = Split-Path -Parent $PSScriptRoot

    function script:Get-ScriptAst {
        <#
        .SYNOPSIS
        Parses a PowerShell file of the repository, failing on a syntax error.
        #>
        [CmdletBinding()]
        [OutputType([System.Management.Automation.Language.ScriptBlockAst])]
        param(
            # The file's path relative to the repository root.
            [Parameter(Mandatory)]
            [string] $Path
        )

        $tokens = $null
        $errors = $null
        $fullPath = Join-Path $script:Repository $Path
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($fullPath, [ref] $tokens, [ref] $errors)
        if ($errors) { throw "$Path does not parse: $($errors[0].Message)" }
        $ast
    }

    function script:Test-RunsDotnetPublish {
        <#
        .SYNOPSIS
        Whether a script runs dotnet publish anywhere in it, however the call is written.
        #>
        [CmdletBinding()]
        [OutputType([bool])]
        param(
            # The file's path relative to the repository root.
            [Parameter(Mandatory)]
            [string] $Path
        )

        $calls = (Get-ScriptAst -Path $Path).FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst] -and
                $node.GetCommandName() -in 'dotnet', 'dotnet.exe' -and
                @($node.CommandElements | Select-Object -Skip 1 | Where-Object {
                        $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                        $_.Value -eq 'publish'
                    }).Count -gt 0
            }, $true)

        @($calls).Count -gt 0
    }
}

Describe 'The installer payload' {
    It 'is published by build/Publish-InstallerPayload.ps1 and by no other script' {
        $scripts = git -C $script:Repository ls-files -- '*.ps1' '*.psm1'
        $LASTEXITCODE | Should -Be 0

        $publishing = @($scripts | Where-Object { Test-RunsDotnetPublish -Path $_ })

        $publishing | Should -Be @('build/Publish-InstallerPayload.ps1')
    }

    It 'is published by no step of a workflow either: a workflow publishes only a lab tool under tests/' {
        $workflows = Get-ChildItem -LiteralPath (Join-Path $script:Repository '.forgejo/workflows') -Filter *.yml

        $lines = $workflows | Select-String -Pattern '^(?!\s*#).*\bdotnet(\.exe)?\s+publish\b'

        # The lab's load driver is published by build.yml for the package; it is no part of the installer.
        $lines | Where-Object { $_.Line -notmatch '\bdotnet(\.exe)?\s+publish\s+tests/' } | Should -BeNullOrEmpty
    }

    It 'is what <_> publishes through' -ForEach @('build/Build-Installer.ps1', 'build/Update-Sbom.ps1') {
        $calls = (Get-ScriptAst -Path $_).FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst] -and
                $node.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Ampersand -and
                $node.CommandElements[0].Extent.Text -match "'Publish-InstallerPayload\.ps1'"
            }, $true)

        @($calls).Count | Should -Be 1
    }
}
