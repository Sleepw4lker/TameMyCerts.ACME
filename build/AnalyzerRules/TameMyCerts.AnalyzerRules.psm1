#Requires -Version 5.1
<#
    The repo's own PSScriptAnalyzer rules (ADR 0032). PSScriptAnalyzerSettings.psd1 names this module
    in CustomRulePath, so the editor and build/Invoke-PowerShellLint.ps1 run them beside the built-in
    rules. A rule here walks the syntax tree and resolves no command, so it is safe to run together
    with every other rule at once.
#>
Set-StrictMode -Version Latest

function Measure-PlusContinuation {
    <#
    .SYNOPSIS
    Flags a message continued with a trailing or a leading plus instead of being built in a variable
    or in parentheses.

    .DESCRIPTION
    In command mode a bare plus is an argument, not an operator. A trailing plus at the end of a line
    becomes an argument of the command on that line, so a cmdlet throws and a native command receives
    it. A plus at the start of the next line ends the first statement and runs on its own, as a unary
    plus on a string, which fails when PowerShell converts the string to a number. The rule flags both:
    a command argument that is an unquoted plus, and a unary plus applied directly to a string.
    Wrapping the concatenation in parentheses, or building the text in a variable, is the fix.

    .EXAMPLE
    Measure-PlusContinuation -ScriptBlockAst $ast
    #>
    [CmdletBinding()]
    [OutputType([Microsoft.Windows.PowerShell.ScriptAnalyzer.Generic.DiagnosticRecord[]])]
    param(
        # The syntax tree of the script under analysis.
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [System.Management.Automation.Language.ScriptBlockAst] $ScriptBlockAst
    )

    # PSScriptAnalyzer calls a rule once for every script block in the file, so a call reports only what
    # belongs directly to its own script block (not to a nested one): a violation is then reported once.
    $bareArgument = {
        param($node)
        $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
        $node.StringConstantType -eq [System.Management.Automation.Language.StringConstantType]::BareWord -and
        $node.Value -ceq '+' -and
        $node.Parent -is [System.Management.Automation.Language.CommandAst] -and
        $node.Parent.CommandElements[0] -ne $node
    }
    $unaryOnString = {
        param($node)
        $node -is [System.Management.Automation.Language.UnaryExpressionAst] -and
        $node.TokenKind -eq [System.Management.Automation.Language.TokenKind]::Plus -and
        ($node.Child -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
        $node.Child -is [System.Management.Automation.Language.ExpandableStringExpressionAst])
    }

    $messages = @{
        Argument = 'A bare + is an argument of the command, not an operator. Build the message in a variable ' +
        'or wrap the concatenation in parentheses.'
        Unary    = 'A + at the start of a line is a unary plus on a string, not a continuation. Build the message ' +
        'in a variable or wrap the concatenation in parentheses.'
    }

    $candidates = $ScriptBlockAst.FindAll({
            param($candidate)
            (& $bareArgument $candidate) -or (& $unaryOnString $candidate)
        }, $true)

    foreach ($node in $candidates) {
        $owner = $node.Parent
        while ($null -ne $owner -and $owner -isnot [System.Management.Automation.Language.ScriptBlockAst]) {
            $owner = $owner.Parent
        }

        if (-not [object]::ReferenceEquals($owner, $ScriptBlockAst)) {
            continue
        }

        $message = if ($node -is [System.Management.Automation.Language.UnaryExpressionAst]) {
            $messages.Unary
        } else {
            $messages.Argument
        }

        [Microsoft.Windows.PowerShell.ScriptAnalyzer.Generic.DiagnosticRecord]::new(
            $message, $node.Extent, 'Measure-PlusContinuation',
            [Microsoft.Windows.PowerShell.ScriptAnalyzer.Generic.DiagnosticSeverity]::Warning, $null)
    }
}

Export-ModuleMember -Function Measure-PlusContinuation
