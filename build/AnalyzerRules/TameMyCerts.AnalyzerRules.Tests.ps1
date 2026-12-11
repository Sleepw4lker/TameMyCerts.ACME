#Requires -Version 7.6
<#
    Tests of the repo's own PSScriptAnalyzer rules: what each flags and what it leaves alone. CI runs
    them in the conventions job beside the lab check suite's self-tests.
#>
BeforeDiscovery {
    Set-StrictMode -Version Latest
}

BeforeAll {
    Set-StrictMode -Version Latest

    $script:Rules = Join-Path $PSScriptRoot 'TameMyCerts.AnalyzerRules.psm1'
    $script:Powershell = (Get-Process -Id $PID).Path

    function script:Get-RuleFinding {
        <#
        .SYNOPSIS
        The findings of the plus continuation rule for the given script text.
        #>
        [CmdletBinding()]
        [OutputType([object[]])]
        param(
            # The PowerShell source to analyse.
            [Parameter(Mandatory)]
            [string] $Source
        )

        # A process of its own, as the lint script runs the analyzer: inside Pester's process
        # PSScriptAnalyzer returns a custom rule's record twice.
        $path = Join-Path $TestDrive 'Source.ps1'
        Set-Content -LiteralPath $path -Value $Source
        $command = 'Invoke-ScriptAnalyzer -Path $env:RULE_TEST_SOURCE -CustomRulePath $env:RULE_TEST_RULES ' +
        '-IncludeRule Measure-PlusContinuation | ForEach-Object { "$($_.Line) $($_.Severity) $($_.RuleName)" }'
        $env:RULE_TEST_SOURCE = $path
        $env:RULE_TEST_RULES = $script:Rules
        $output = & $script:Powershell -NoProfile -NonInteractive -Command $command
        @($output | Where-Object { $_ } | ForEach-Object {
                $line, $severity, $ruleName = $_ -split ' '
                [pscustomobject] @{ Line = [int] $line; Severity = $severity; RuleName = $ruleName }
            })
    }
}

Describe 'The plus continuation rule' {
    It 'flags <Name>' -ForEach @(
        @{ Name = 'a bare plus between two strings given to a cmdlet'; Source = 'Write-Warning "a" + ''b''' }
        @{ Name = 'a trailing plus on the line of a cmdlet'; Source = "Write-Warning ""a "" +`n    'b'" }
        @{ Name = 'a bare plus given to a native command'; Source = 'git commit -m "Fix " + "#675"' }
        @{ Name = 'a trailing plus on the line of a native command'; Source = "git commit -m ""Fix "" +`n    '#675'" }
        @{ Name = 'a plus statement on the line after a command'; Source = "Write-Warning ""a""`n+ 'rest'" }
        @{ Name = 'a unary plus on an expandable string'; Source = '$x = +"a $y"' }
        @{ Name = 'a unary plus on a literal string'; Source = '$x = +''a''' }
    ) {
        Get-RuleFinding -Source $Source | Should -Not -BeNullOrEmpty
    }

    It 'leaves <Name> alone' -ForEach @(
        @{ Name = 'the parenthesized concatenation'; Source = 'Write-Warning ("a " + ''b'')' }
        @{ Name = 'a concatenation assigned to a variable'; Source = '$a = $b + $c' }
        @{ Name = 'a plus in single quotes as an argument'; Source = 'git log ''+''' }
        @{ Name = 'a plus in double quotes as an argument'; Source = 'git log "+"' }
        @{ Name = 'a plus in an array'; Source = '$x = @(''+'')' }
        @{ Name = 'an argument that starts with a plus'; Source = 'git log +x' }
        @{ Name = 'a concatenation of strings in an expression'; Source = '$x = "a" + ''b''' }
        @{ Name = 'a unary plus on a number'; Source = '$x = +5' }
    ) {
        Get-RuleFinding -Source $Source | Should -BeNullOrEmpty
    }

    It 'leaves an occurrence alone that is suppressed where it occurs' {
        $source = @'
function Test-Suppressed {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('Measure-PlusContinuation', '',
        Justification = 'The native tool takes a bare plus.')]
    [CmdletBinding()]
    param()

    git log + x
}
'@
        Get-RuleFinding -Source $source | Should -BeNullOrEmpty
    }

    It 'reports a violation nested in <Name> once' -ForEach @(
        @{ Name = 'a function body'; Source = "function Test-Nested {`n    Write-Warning ""a"" + 'b'`n}" }
        @{ Name = 'an if block'; Source = "function Test-Nested {`n    if (`$true) {`n        git log +`n    }`n}" }
        @{ Name = 'a script block'; Source = "`$x = { { Write-Warning ""a"" + 'b' } }" }
        @{ Name = 'a unary plus in a function'; Source = "function Test-Nested {`n    + 'rest'`n}" }
    ) {
        @(Get-RuleFinding -Source $Source).Count | Should -Be 1
    }

    It 'reports a finding as a warning with the rule name' {
        $finding = Get-RuleFinding -Source 'Write-Warning "a" + ''b'''
        $finding[0].Severity | Should -Be 'Warning'
        $finding[0].RuleName | Should -Match 'Measure-PlusContinuation$'
    }
}
