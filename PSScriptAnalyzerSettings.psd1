# PSScriptAnalyzer settings for this repo. See docs/conventions/powershell.md.
#
# All default rules run, plus the formatting rules from the built-in CodeFormattingOTBS preset
# (copied below, since a settings file can't include a preset) and a few stricter extras.
# The VS Code PowerShell extension picks this file up automatically from the repo root; CI runs
# it with `Invoke-ScriptAnalyzer -Recurse -Settings ./PSScriptAnalyzerSettings.psd1`.
@{
    Severity     = @('ParseError', 'Error', 'Warning', 'Information')

    # The repo's own rules (ADR 0032). IncludeDefaultRules keeps the built-in rules running beside them.
    CustomRulePath       = @('./build/AnalyzerRules/TameMyCerts.AnalyzerRules.psm1')
    IncludeDefaultRules  = $true

    ExcludeRules = @(
        # None. PSUseBOMForUnicodeEncodedFile is on: the server-facing scripts run on Windows
        # PowerShell 5.1, which needs the BOM to read non-ASCII characters (ADR 0036).
    )

    Rules        = @{
        # --- Formatting: CodeFormattingOTBS preset ---------------------------------------------
        PSPlaceOpenBrace                   = @{
            Enable             = $true
            OnSameLine         = $true
            NewLineAfter       = $true
            IgnoreOneLineBlock = $true
        }

        PSPlaceCloseBrace                  = @{
            Enable             = $true
            NewLineAfter       = $false
            IgnoreOneLineBlock = $true
            NoEmptyLineBefore  = $false
        }

        PSUseConsistentIndentation         = @{
            Enable              = $true
            Kind                = 'space'
            PipelineIndentation = 'IncreaseIndentationForFirstPipeline'
            IndentationSize     = 4
        }

        PSUseConsistentWhitespace          = @{
            Enable                                  = $true
            CheckInnerBrace                         = $true
            CheckOpenBrace                          = $true
            CheckOpenParen                          = $true
            CheckOperator                           = $true
            CheckPipe                               = $true
            CheckPipeForRedundantWhitespace         = $false
            CheckSeparator                          = $true
            CheckParameter                          = $false
            IgnoreAssignmentOperatorInsideHashTable = $true
        }

        PSAlignAssignmentStatement         = @{
            Enable         = $true
            CheckHashtable = $true
        }

        PSUseCorrectCasing                 = @{
            Enable = $true
        }

        # --- Additions beyond the preset --------------------------------------------------------
        # 120 rather than PoshCode's 115: matches PSScriptAnalyzer's default and the C# limit.
        PSAvoidLongLines                   = @{
            Enable            = $true
            MaximumLineLength = 120
        }

        PSAvoidSemicolonsAsLineTerminators = @{
            Enable = $true
        }

        PSAvoidUsingPositionalParameters   = @{
            Enable           = $true
            CommandAllowList = @()
        }

        # Help goes at the top, inside the function body.
        PSProvideCommentHelp               = @{
            Enable                  = $true
            ExportedOnly            = $true
            BlockComment            = $true
            VSCodeSnippetCorrection = $false
            Placement               = 'begin'
        }

        # Syntax must parse on both targets: the server-facing scripts run on Windows PowerShell 5.1,
        # the rest on PowerShell 7.6 (ADR 0036). One rule for every file lets a script move between them.
        PSUseCompatibleSyntax              = @{
            Enable         = $true
            TargetVersions = @('5.1', '7.6')
        }
    }
}
