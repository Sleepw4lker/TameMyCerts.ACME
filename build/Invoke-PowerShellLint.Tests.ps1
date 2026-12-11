#Requires -Version 7.6
<#
    Tests of the PowerShell lint itself (build/Invoke-PowerShellLint.ps1): a script that does not
    parse fails it, so does one without a UTF-8 BOM, and one that parses, carries the BOM and follows
    the conventions passes it. Each test runs the whole lint, unchanged, in a throwaway git
    repository of its own that tracks only the fixture, so no broken script is ever tracked here. CI
    runs these tests in the conventions job beside the analyzer rules' tests.
#>
BeforeDiscovery {
    Set-StrictMode -Version Latest
}

BeforeAll {
    Set-StrictMode -Version Latest

    $script:Repository = Split-Path -Parent $PSScriptRoot
    $script:Powershell = (Get-Process -Id $PID).Path

    function script:Invoke-LintOn {
        <#
        .SYNOPSIS
        Runs the lint in a throwaway repository that tracks one script with the given source, and
        returns its exit code and output.
        #>
        [CmdletBinding()]
        [OutputType([pscustomobject])]
        param(
            # The PowerShell source of the one tracked script.
            [Parameter(Mandatory)]
            [string] $Source,

            # How the fixture is encoded on disk; the conventions want utf8BOM.
            [ValidateSet('utf8BOM', 'utf8NoBOM')]
            [string] $Encoding = 'utf8BOM'
        )

        # The lint reads the settings and the custom rules from the repository it sits in; both are
        # copied there untracked, so only the fixture is analysed.
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path (Join-Path $root 'build/AnalyzerRules')
        Copy-Item -LiteralPath (Join-Path $script:Repository 'build/Invoke-PowerShellLint.ps1') `
            -Destination (Join-Path $root 'build')
        Copy-Item -LiteralPath (Join-Path $script:Repository 'build/AnalyzerRules/TameMyCerts.AnalyzerRules.psm1') `
            -Destination (Join-Path $root 'build/AnalyzerRules')
        Copy-Item -LiteralPath (Join-Path $script:Repository 'PSScriptAnalyzerSettings.psd1') -Destination $root
        Set-Content -LiteralPath (Join-Path $root 'Fixture.ps1') -Value $Source -Encoding $Encoding

        $null = git -C $root init --quiet
        $null = git -C $root -c core.autocrlf=false add Fixture.ps1

        # CI hands the lint the PSScriptAnalyzer it unpacked from the package mirror; elsewhere the
        # lint finds the installed one itself.
        $lint = Join-Path $root 'build/Invoke-PowerShellLint.ps1'
        $arguments = @('-NoProfile', '-NonInteractive', '-File', $lint, '-Serial')
        if ($env:MIRROR_MODULES) {
            $arguments += @('-AnalyzerPath', (Join-Path $env:MIRROR_MODULES 'PSScriptAnalyzer/PSScriptAnalyzer.psd1'))
        }

        $output = & $script:Powershell @arguments 2>&1 | ForEach-Object { "$_" }
        [pscustomobject] @{ ExitCode = $LASTEXITCODE; Output = $output -join "`n" }
    }
}

Describe 'The PowerShell lint' {
    It 'fails a script that does not parse, naming the parse error' {
        $result = Invoke-LintOn -Source "if (`$true) {`n    Write-Output 'unclosed'`n"

        $result.ExitCode | Should -Not -Be 0
        $result.Output | Should -Match 'ParseError'
        $result.Output | Should -Match 'MissingEndCurlyBrace'
        $result.Output | Should -Not -Match 'no findings'
    }

    It 'fails a script without a UTF-8 BOM, naming the file, even when it holds only ASCII' {
        $result = Invoke-LintOn -Source "Set-StrictMode -Version Latest`n`nWrite-Output 'parsed'" -Encoding utf8NoBOM

        $result.ExitCode | Should -Not -Be 0
        $result.Output | Should -Match 'Fixture\.ps1\s+1\s+Error\s+MissingUtf8Bom'
        $result.Output | Should -Not -Match 'no findings'
    }

    It 'passes a script that parses, carries a UTF-8 BOM and follows the conventions' {
        $result = Invoke-LintOn -Source "Set-StrictMode -Version Latest`n`nWrite-Output 'parsed'" -Encoding utf8BOM

        $result.Output | Should -Match '1 scripts, no findings'
        $result.Output | Should -Not -Match 'MissingUtf8Bom'
        $result.ExitCode | Should -Be 0
    }
}
