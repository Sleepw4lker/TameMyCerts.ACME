#Requires -Version 7.6
<#
.SYNOPSIS
    Returns the release notes of one version: its section of CHANGELOG.md, without the heading.

.DESCRIPTION
    ADR 0033: the notes of a release are written in CHANGELOG.md, in the pull requests that make the
    changes, and the release takes them as written. The section is the text between
    "## [<version>]" and the next "## " heading. A missing or empty section is an error, so that a
    release cannot be drafted before its notes exist.

.EXAMPLE
    ./build/Get-ReleaseNotes.ps1 -Version 1.0.0
#>
[CmdletBinding()]
[OutputType([string])]
param(
    # The version, as <major>.<minor>.<patch> with no leading "v".
    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string] $Version,

    # The changelog to read. CHANGELOG.md at the repository root by default.
    [string] $Path = (Join-Path (Split-Path -Parent $PSScriptRoot) 'CHANGELOG.md')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$lines = Get-Content -LiteralPath $Path
$heading = "## [$Version]"
$start = [Array]::FindIndex([string[]] $lines, [Predicate[string]] {
        param($line)
        $line -eq $heading -or $line.StartsWith("$heading ")
    })

if ($start -lt 0) {
    throw "$Path has no section '$heading'. Rename [Unreleased] to [$Version] with the release date " +
    'in the release pull request, then tag (docs/contributing.md, "Releasing").'
}

$end = $start + 1
while ($end -lt $lines.Count -and -not $lines[$end].StartsWith('## ')) { $end++ }

# A range in PowerShell counts down when its end is below its start, so an empty section is caught
# here rather than read backwards.
$notes = if ($end -gt $start + 1) { ($lines[($start + 1)..($end - 1)] -join "`n").Trim() } else { '' }
if (-not $notes) {
    throw "The section '$heading' in $Path is empty."
}

$notes
