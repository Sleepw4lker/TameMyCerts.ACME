#Requires -Version 7.6
<#
.SYNOPSIS
    Runs PSScriptAnalyzer over every tracked PowerShell file and fails on any parse error, Error or
    Warning, and on any tracked PowerShell file without a UTF-8 BOM.

.DESCRIPTION
    ADR 0032: the settings in PSScriptAnalyzerSettings.psd1 are the conventions, and this is the check
    CI runs. Only tracked files are analysed, so the client tools the interoperability tier downloads
    into artifacts/ are left alone.

    ADR 0036: every PowerShell file (*.ps1, *.psm1, *.psd1) carries a UTF-8 BOM. The analyzer's own
    rule, PSUseBOMForUnicodeEncodedFile, fires only on a file that already holds a non-ASCII character,
    so the script checks the first three bytes of every tracked PowerShell file itself, the settings
    file included, and names each file without the BOM as a MissingUtf8Bom finding.

    PSScriptAnalyzer 1.25 on PowerShell 7.6 runs a file's rules in parallel, and the rules that resolve
    commands (aliases, positional parameters, cmdlet usage, casing, ShouldProcess) share one command
    lookup. Two of them at the same moment crash it ("The term 'Get-Command' is not recognized", a
    NullReferenceException) or deadlock it inside Invoke-ScriptAnalyzer, which under load happened in
    a third of the runs on the interoperability module. Each of them alone, and every other rule
    together, is reliable. So each file is analysed with every other rule in one call and then with
    the command-resolving rules one at a time.

    That shared lookup lives inside one process, so separate processes do not disturb each other: the
    tracked files are split into batches of about the same total size and every batch is analysed by a
    child process of its own, all of them at the same time. The slowest file bounds the run, not the
    sum of them. -Serial analyses everything in one child process, one file after the other.

    Each child process reports each file as it finishes it; when one fails or runs past its timeout, a
    new one carries on with that batch from the file it stopped at, and only a file that fails in every
    one of its attempts fails the check. That is the safety net, not the fix. Whatever the number of
    processes, the findings are reported in the order of the tracked files, so the table is the same.

    PSScriptAnalyzer is pinned to the version CI uses, and the child processes import it by path. The
    caller says which copy: -AnalyzerPath names its manifest (CI passes the one it unpacked from the
    organisation's package mirror), or else a PSScriptAnalyzer of that version already imported into
    the calling session is used, or else the one installed for the user. The script installs nothing.

.EXAMPLE
    ./build/Invoke-PowerShellLint.ps1

.EXAMPLE
    ./build/Invoke-PowerShellLint.ps1 -Serial

.EXAMPLE
    ./build/Invoke-PowerShellLint.ps1 -AnalyzerPath ./modules/PSScriptAnalyzer/PSScriptAnalyzer.psd1
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding()]
param(
    # Comma-separated tracked paths to analyse, in order, writing one JSON line per file analysed.
    # Used by the script itself, in the child process.
    [string] $ChildFiles,

    # The manifest (PSScriptAnalyzer.psd1) of the PSScriptAnalyzer to analyse with; it must be the
    # pinned version. Without it, an imported or installed PSScriptAnalyzer of that version is used.
    [string] $AnalyzerPath,

    # How many child processes analyse at the same time. More than this rarely helps: the largest
    # file bounds the run.
    [ValidateRange(1, 64)]
    [int] $Processes = [Math]::Min(6, [Environment]::ProcessorCount),

    # Analyse everything in one child process, one file after the other (for debugging).
    [switch] $Serial,

    # How many processes a single file may fail in before its failure counts.
    [int] $Attempts = 5,

    # How long one child process may take for all the files it was given; a child past this has hung.
    # A whole run took 79 to 171 s in CI on a quiet runner, bounded by the child with the largest
    # file, and that child ran past two minutes on a busy one (#1031). Ten minutes is well above
    # that and still leaves room for one more attempt inside the CI step's twenty minutes.
    [timespan] $ChildTimeout = [timespan]::FromMinutes(10)
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot
$settings = Join-Path $repository 'PSScriptAnalyzerSettings.psd1'
$analyzerVersion = '1.25.0'
$resultMarker = 'LINT-RESULT '

# The rules that resolve commands through PSScriptAnalyzer's shared lookup, which must not run at the
# same time as each other (see the description above).
$commandResolvingRules = @(
    'PSAvoidUsingCmdletAliases'
    'PSAvoidUsingPositionalParameters'
    'PSUseCmdletCorrectly'
    'PSUseCorrectCasing'
    'PSShouldProcess'
)

if ($ChildFiles) {
    # The settings name the custom rule module relative to the current location, which is the repository.
    Set-Location -LiteralPath $repository
    Import-Module -Name $AnalyzerPath
    foreach ($file in $ChildFiles.Split(',')) {
        $path = Join-Path $repository $file

        # A file that does not parse is a finding of its own, whatever the analyzer makes of it: with
        # the settings' severities PSScriptAnalyzer reports no record at all for a syntax error unless
        # some other rule happens to fire on the broken text (#841). Its rules are not run on it, as
        # they would only report the same parse error once per pass.
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref] $null, [ref] $parseErrors)
        if ($parseErrors) {
            $results = @($parseErrors | ForEach-Object {
                    [pscustomobject] @{
                        Line     = $_.Extent.StartLineNumber
                        Severity = 'ParseError'
                        RuleName = $_.ErrorId
                        Message  = $_.Message
                    }
                })
        } else {
            $results = @(Invoke-ScriptAnalyzer -Path $path -Settings $settings -ExcludeRule $commandResolvingRules)
            foreach ($rule in $commandResolvingRules) {
                $results += @(Invoke-ScriptAnalyzer -Path $path -Settings $settings -IncludeRule $rule)
            }
        }

        $found = @($results |
                Where-Object { "$($_.Severity)" -in 'ParseError', 'Error', 'Warning' } |
                ForEach-Object {
                    [pscustomobject] @{
                        File     = $file
                        Line     = $_.Line
                        Severity = "$($_.Severity)"
                        Rule     = $_.RuleName
                        Message  = $_.Message
                    }
                })
        $line = ConvertTo-Json -InputObject ([pscustomobject] @{ File = $file; Findings = $found }) -Compress -Depth 4
        [Console]::Out.WriteLine($resultMarker + $line)
    }
    return
}

# The child processes import PSScriptAnalyzer by the path of its manifest: the caller's, or that of the
# pinned version imported into this session, or else installed for the user.
if (-not $AnalyzerPath) {
    $found = @(Get-Module -Name PSScriptAnalyzer) + @(Get-Module -ListAvailable -Name PSScriptAnalyzer) |
        Where-Object { $_.Version -eq [version] $analyzerVersion } | Select-Object -First 1
    if (-not $found) {
        $hint = "Install that version for the user, or pass -AnalyzerPath (docs/conventions/powershell.md)."
        throw "PSScriptAnalyzer $analyzerVersion is neither imported nor installed. $hint"
    }
    $AnalyzerPath = Join-Path $found.ModuleBase 'PSScriptAnalyzer.psd1'
}
$AnalyzerPath = (Resolve-Path -LiteralPath $AnalyzerPath).Path
$analyzer = Test-ModuleManifest -Path $AnalyzerPath
if ($analyzer.Version -ne [version] $analyzerVersion) {
    throw "$AnalyzerPath is PSScriptAnalyzer $($analyzer.Version), not the pinned $analyzerVersion."
}
Write-Host "Using PSScriptAnalyzer $($analyzer.Version) from $($analyzer.ModuleBase)."

Push-Location $repository
try {
    $tracked = @(git ls-files '*.ps1' '*.psm1' '*.psd1')
} finally {
    Pop-Location
}
$scripts = @($tracked | Where-Object { $_ -ne 'PSScriptAnalyzerSettings.psd1' })

# A missing BOM is a finding of its own (see the description above): EF BB BF are the first three bytes.
$bomFindings = @{}
foreach ($file in $tracked) {
    $bytes = [System.IO.File]::ReadAllBytes((Join-Path $repository $file))
    if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) {
        $bomFindings[$file] = [pscustomobject] @{
            File     = $file
            Line     = 1
            Severity = 'Error'
            Rule     = 'MissingUtf8Bom'
            Message  = 'The file has no UTF-8 BOM; every PowerShell file carries one.'
        }
    }
}

function Split-IntoBatch {
    <#
    .SYNOPSIS
    Splits the files into the given number of batches of about the same total size: the largest file
    first, each into the batch that holds the least so far. A batch keeps its files largest first.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        # Tracked paths, relative to the repository.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Files,

        # How many batches at most; none is left empty.
        [Parameter(Mandatory)]
        [int] $Count
    )

    $number = [Math]::Max(1, [Math]::Min($Count, $Files.Count))
    $batches = foreach ($index in 1..$number) {
        [pscustomobject] @{ Size = [long] 0; Files = [System.Collections.Generic.List[string]]::new() }
    }

    $bySize = $Files | ForEach-Object {
        [pscustomobject] @{ File = $_; Size = (Get-Item -LiteralPath (Join-Path $repository $_)).Length }
    } | Sort-Object -Property @{ Expression = 'Size'; Descending = $true }, File

    foreach ($entry in $bySize) {
        $smallest = $batches | Sort-Object -Property Size | Select-Object -First 1
        $smallest.Files.Add($entry.File)
        $smallest.Size += $entry.Size
    }

    @($batches | ForEach-Object { , $_.Files.ToArray() })
}

function Invoke-ChildStart {
    <#
    .SYNOPSIS
    Starts the analysis of the given files in a child process and returns the running process with
    its two output readers; Receive-Child collects it.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # Tracked paths to analyse, in order.
        [Parameter(Mandatory)]
        [string[]] $Files
    )

    $start = [System.Diagnostics.ProcessStartInfo]::new('pwsh')
    $arguments = @('-NoProfile', '-NonInteractive', '-File', $PSCommandPath, '-ChildFiles', ($Files -join ','),
        '-AnalyzerPath', $AnalyzerPath)
    foreach ($argument in $arguments) {
        $start.ArgumentList.Add($argument)
    }
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.UseShellExecute = $false

    $process = [System.Diagnostics.Process]::Start($start)
    [pscustomobject] @{
        Process        = $process
        StandardOutput = $process.StandardOutput.ReadToEndAsync()
        StandardError  = $process.StandardError.ReadToEndAsync()
    }
}

function Receive-Child {
    <#
    .SYNOPSIS
    Waits for a child process started by Invoke-ChildStart and returns its output lines. A child still
    running after the timeout has hung (PSScriptAnalyzer can deadlock as well as crash) and is killed;
    what it reported before that is kept.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        # What Invoke-ChildStart returned.
        [Parameter(Mandatory)]
        [pscustomobject] $Child,

        # How long the child may take for all its files.
        [Parameter(Mandatory)]
        [timespan] $Timeout
    )

    $process = $Child.Process
    try {
        if (-not $process.WaitForExit([int] $Timeout.TotalMilliseconds)) {
            $process.Kill($true)
            $process.WaitForExit()
            "The analysis did not finish within $Timeout and was stopped."
        }

        ($Child.StandardOutput.Result + $Child.StandardError.Result) -split "`r?`n" | Where-Object { $_ }
    } finally {
        $process.Dispose()
    }
}

# A batch is the files one child process analyses; -Serial is one batch of everything, in the order git
# lists it.
if ($Serial) {
    $batches = @(, @($scripts))
} else {
    $batches = @(Split-IntoBatch -Files $scripts -Count $Processes)
}

$state = @(foreach ($batch in $batches) {
        [pscustomobject] @{ Files = @($batch); Done = 0 }
    })
$resultsByFile = @{}
$failures = @{}

while ($true) {
    $open = @($state | Where-Object { $_.Done -lt $_.Files.Count })
    if ($open.Count -eq 0) { break }

    # Every batch with files left gets a child process, all at the same time.
    $running = foreach ($batch in $open) {
        [pscustomobject] @{
            Batch = $batch
            Child = Invoke-ChildStart -Files @($batch.Files[$batch.Done..($batch.Files.Count - 1)])
        }
    }

    foreach ($entry in $running) {
        $batch = $entry.Batch
        $output = @(Receive-Child -Child $entry.Child -Timeout $ChildTimeout)

        foreach ($line in $output) {
            $text = "$line"
            if ($text.StartsWith($resultMarker)) {
                $result = $text.Substring($resultMarker.Length) | ConvertFrom-Json
                $resultsByFile[[string] $result.File] = @($result.Findings)
                $batch.Done++
            }
        }

        # A child that stopped short failed, whatever its exit code says.
        if ($batch.Done -lt $batch.Files.Count) {
            $failed = $batch.Files[$batch.Done]
            $failures[$failed] = 1 + [int] $failures[$failed]
            $reason = ($output | Where-Object { -not "$_".StartsWith($resultMarker) } |
                    Select-Object -First 3) -join " "
            Write-Host "PSScriptAnalyzer failed on $failed (attempt $($failures[$failed]) of $Attempts): $reason"

            if ($failures[$failed] -ge $Attempts) {
                throw "PSScriptAnalyzer could not analyse $failed in $Attempts attempts."
            }
        }
    }
}

# In the order of the tracked files, whichever batch and process analysed them; a file's missing BOM
# comes before what the analyzer found in it.
$findings = @(foreach ($file in $tracked) {
        if ($bomFindings.ContainsKey($file)) { $bomFindings[$file] }
        if ($resultsByFile.ContainsKey($file)) { $resultsByFile[$file] }
    })

if ($findings.Count -gt 0) {
    $findings | Format-Table -AutoSize -Property File, Line, Severity, Rule, Message |
        Out-String -Width 250 | Write-Host
    throw "The lint reported $($findings.Count) finding(s). See docs/conventions/powershell.md."
}

Write-Host "PSScriptAnalyzer $analyzerVersion`: $($scripts.Count) scripts, no findings."
