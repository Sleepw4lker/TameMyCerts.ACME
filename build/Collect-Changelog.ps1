#Requires -Version 7.6
<#
.SYNOPSIS
    Moves the changelog fragments in changelog.d into the [Unreleased] section of CHANGELOG.md, or,
    with -WhatIf, checks that every fragment would collect and changes nothing.

.DESCRIPTION
    A pull request records each user-visible change as a fragment of its own,
    changelog.d/<issue>-<words>.<section>.md, and never edits CHANGELOG.md, so that two open pull
    requests never change the same file (ADR 0127). Before a release, in the pull request that sets
    the version heading, this script moves every fragment into "## [Unreleased]" and deletes it.

    <section> is one of Keep a Changelog's: added, changed, deprecated, removed, fixed, security.
    Each fragment goes under its "### <Section>" heading. A section [Unreleased] lacks is created in
    its place in Keep a Changelog's order (Added, Changed, Deprecated, Removed, Fixed, Security), and
    "## [Unreleased]" itself is created above the newest release's section when it is missing.
    Within a section, the fragments go after the entries already there, ordered by file name.

    A fragment holds one or more entries in CHANGELOG.md's own style: each starts with "- " in the
    first column, its continuation lines are indented by two spaces, and there is no blank line
    between them. Leading and trailing blank lines and trailing spaces are dropped. A fragment holds
    the User Guide's characters only (build/user-guide-characters.json), because CHANGELOG.md is
    part of the guide. Every fragment is checked before anything is written, so one bad fragment
    changes nothing, and every fault of every fragment is reported at once.

    changelog.d/README.md is not a fragment; every other file in changelog.d is one.

    CHANGELOG.md keeps its line endings and its encoding (a UTF-8 byte order mark stays, or stays
    absent). Nothing is committed: review the result with git diff and commit it with the release.

    -AssertCollected changes nothing and fails while any fragment is left in changelog.d. The tag
    build runs it, so that a release is never drafted with entries missing from its notes.

.EXAMPLE
    ./build/Collect-Changelog.ps1 -WhatIf

    Checks every fragment and lists where each would go; changes nothing. CI runs this on every run.

.EXAMPLE
    ./build/Collect-Changelog.ps1

    Collects the fragments into CHANGELOG.md and deletes them.

.EXAMPLE
    ./build/Collect-Changelog.ps1 -AssertCollected

    Fails when a fragment has not been collected. The tag build runs this.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the run log.')]
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Collect')]
[OutputType([pscustomobject])]
param(
    # Change nothing; fail while any fragment is left in changelog.d.
    [Parameter(Mandatory, ParameterSetName = 'AssertCollected')]
    [switch] $AssertCollected,

    # The repository to work on: the folder holding CHANGELOG.md and changelog.d.
    [ValidateNotNullOrEmpty()]
    [string] $RepositoryPath = (Split-Path -Parent $PSScriptRoot)
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Keep a Changelog's sections, in its order: the file name's <section> to the heading's title.
$sections = [ordered]@{
    added      = 'Added'
    changed    = 'Changed'
    deprecated = 'Deprecated'
    removed    = 'Removed'
    fixed      = 'Fixed'
    security   = 'Security'
}

$changelogPath = Join-Path $RepositoryPath 'CHANGELOG.md'
$fragmentFolder = Join-Path $RepositoryPath 'changelog.d'

# Every file of changelog.d but its README, ordered by name as ordinal strings, the same on every machine.
$fragments = @(
    if (Test-Path -LiteralPath $fragmentFolder -PathType Container) {
        Get-ChildItem -LiteralPath $fragmentFolder -File | Where-Object { $_.Name -ne 'README.md' }
    }
)
if ($fragments.Count -gt 1) {
    [Array]::Sort([string[]] @($fragments | ForEach-Object { $_.Name }), $fragments, [StringComparer]::Ordinal)
}

if ($AssertCollected) {
    if ($fragments.Count -gt 0) {
        $message = ("$($fragments.Count) changelog fragments are not collected into CHANGELOG.md: " +
            "$($fragments.Name -join ', '). Run build/Collect-Changelog.ps1 in the pull request that sets " +
            'the version heading, merge it, and tag that merge commit.')
        throw $message
    }
    Write-Host 'No changelog fragment is left in changelog.d.'
    return
}

if ($fragments.Count -eq 0) {
    Write-Host 'No changelog fragments to collect.'
    return
}

# The characters CHANGELOG.md may hold, as the documentation tests read them (DocumentationTests).
$characterTable = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'user-guide-characters.json') -Raw |
    ConvertFrom-Json -AsHashtable
$allowedSymbols = [Collections.Generic.HashSet[int]]::new()
foreach ($key in $characterTable.allowedSymbols.Keys) {
    $null = $allowedSymbols.Add([Convert]::ToInt32($key.Substring(2), 16))
}
$letterOrMark = @(
    [Globalization.UnicodeCategory]::UppercaseLetter
    [Globalization.UnicodeCategory]::LowercaseLetter
    [Globalization.UnicodeCategory]::TitlecaseLetter
    [Globalization.UnicodeCategory]::ModifierLetter
    [Globalization.UnicodeCategory]::OtherLetter
    [Globalization.UnicodeCategory]::NonSpacingMark
    [Globalization.UnicodeCategory]::SpacingCombiningMark
    [Globalization.UnicodeCategory]::EnclosingMark
)

function Get-CharacterFault {
    <#
    .SYNOPSIS
    Each character of a line the User Guide does not allow, as "<name>:<line>:<column>: U+XXXX NAME".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Name,

        [Parameter(Mandatory)]
        [int] $LineNumber,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Line
    )

    $column = 0
    foreach ($rune in $Line.EnumerateRunes()) {
        $column++
        $allowed = if ($rune.IsAscii) {
            ($rune.Value -ge 0x20 -and $rune.Value -lt 0x7F) -or $rune.Value -eq 0x09
        } else {
            $allowedSymbols.Contains($rune.Value) -or $letterOrMark -contains [Text.Rune]::GetUnicodeCategory($rune)
        }
        if (-not $allowed) {
            $code = 'U+{0:X4}' -f $rune.Value
            if ($characterTable.names.Contains($code)) {
                $code = "$code $($characterTable.names[$code])"
            }
            "${Name}:${LineNumber}:${column}: $code"
        }
    }
}

# Every fragment is read and checked before anything is written.
$entries = [ordered]@{}
foreach ($key in $sections.Keys) {
    $entries[$key] = [Collections.Generic.List[string]]::new()
}
$collected = [Collections.Generic.List[pscustomobject]]::new()
$faults = [Collections.Generic.List[string]]::new()
$strictUtf8 = [Text.UTF8Encoding]::new($false, $true)

foreach ($fragment in $fragments) {
    $name = $fragment.Name
    if ($name -cnotmatch '^[0-9]+-[a-z0-9]+(-[a-z0-9]+)*\.(?<section>[a-z]+)\.md$') {
        $faults.Add("${name}: not named <issue>-<words>.<section>.md, as in 1898-collect-changelog.fixed.md.")
        continue
    }
    $section = $Matches.section
    if (-not $sections.Contains($section)) {
        $faults.Add("${name}: '$section' is not a section; use one of $($sections.Keys -join ', ').")
        continue
    }

    try {
        $text = [IO.File]::ReadAllText($fragment.FullName, $strictUtf8)
    } catch [Text.DecoderFallbackException] {
        $faults.Add("${name}: not UTF-8.")
        continue
    }

    $lines = @($text -split '\r?\n' | ForEach-Object { $_.TrimEnd() })
    $first = 0
    while ($first -lt $lines.Count -and $lines[$first] -eq '') { $first++ }
    $last = $lines.Count - 1
    while ($last -ge $first -and $lines[$last] -eq '') { $last-- }
    if ($last -lt $first) {
        $faults.Add("${name}: empty; a fragment holds at least one entry.")
        continue
    }

    $before = $faults.Count
    for ($i = $first; $i -le $last; $i++) {
        $line = $lines[$i]
        $number = $i + 1
        if ($line -eq '') {
            $faults.Add("${name}:${number}: a blank line between entries; entries follow each other without one.")
        } elseif ($i -eq $first -and $line -cnotmatch '^- \S') {
            $faults.Add(("${name}:${number}: the first line is not an entry; an entry starts with '- ' in " +
                    'the first column.'))
        } elseif ($line -cnotmatch '^(- |  )\S') {
            $faults.Add(("${name}:${number}: neither an entry ('- ' in the first column) nor its continuation " +
                    '(indented by two spaces).'))
        }
        foreach ($fault in Get-CharacterFault -Name $name -LineNumber $number -Line $line) {
            $faults.Add("$fault; CHANGELOG.md holds ASCII punctuation only.")
        }
    }
    if ($faults.Count -gt $before) {
        continue
    }

    $entries[$section].AddRange([string[]] $lines[$first..$last])
    $collected.Add([pscustomobject]@{ Fragment = $name; Section = $sections[$section] })
}

if ($faults.Count -gt 0) {
    $message = ("$($faults.Count) faults in the changelog fragments of changelog.d; nothing was collected:" +
        "`n$($faults -join "`n")")
    throw $message
}

# CHANGELOG.md is rewritten with the byte order mark and the line endings it had.
$bytes = [IO.File]::ReadAllBytes($changelogPath)
$hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
$text = $strictUtf8.GetString($bytes)
if ($hasBom) {
    $text = $text.Substring(1)
}
$newline = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
$changelog = [Collections.Generic.List[string]]::new([string[]] ($text -split '\r?\n'))

function Find-Line {
    <#
    .SYNOPSIS
    The index of the first line from From up to (not including) To that matches Pattern, or -1.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)]
        [string] $Pattern,

        [int] $From = 0,

        [int] $To = $changelog.Count
    )

    for ($i = $From; $i -lt $To; $i++) {
        if ($changelog[$i] -cmatch $Pattern) {
            return $i
        }
    }
    return -1
}

$start = Find-Line -Pattern '^## \[Unreleased\]\s*$'
if ($start -lt 0) {
    $start = Find-Line -Pattern '^## '
    if ($start -lt 0) {
        throw "$changelogPath has no release section to put an [Unreleased] section above."
    }
    $changelog.InsertRange($start, [string[]] @('## [Unreleased]', ''))
}

foreach ($key in $sections.Keys) {
    if ($entries[$key].Count -eq 0) {
        continue
    }

    $title = $sections[$key]
    $end = Find-Line -Pattern '^## ' -From ($start + 1)
    if ($end -lt 0) {
        $end = $changelog.Count
    }

    $heading = Find-Line -Pattern "^### $title\s*$" -From ($start + 1) -To $end
    if ($heading -lt 0) {
        # In front of the first later section [Unreleased] has, or at its end.
        $later = @($sections.Values | Select-Object -Skip ([array]::IndexOf(@($sections.Keys), $key) + 1))
        $at = -1
        if ($later.Count -gt 0) {
            $at = Find-Line -Pattern "^### ($($later -join '|'))\s*$" -From ($start + 1) -To $end
        }
        if ($at -lt 0) {
            $at = $end
        }
        $new = [Collections.Generic.List[string]]::new()
        if ($changelog[$at - 1] -ne '') {
            $new.Add('')
        }
        $new.AddRange([string[]] @("### $title", ''))
        $new.AddRange($entries[$key])
        $new.Add('')
        $changelog.InsertRange($at, $new)
        continue
    }

    # After the section's last entry: its last non-blank line before the next heading.
    $next = Find-Line -Pattern '^#{2,3} ' -From ($heading + 1) -To $end
    if ($next -lt 0) {
        $next = $end
    }
    $after = $next - 1
    while ($after -gt $heading -and $changelog[$after].Trim() -eq '') { $after-- }
    $insert = [Collections.Generic.List[string]]::new()
    if ($after -eq $heading) {
        $insert.Add('')
    }
    $insert.AddRange($entries[$key])
    $changelog.InsertRange($after + 1, $insert)
}

$collected

if ($PSCmdlet.ShouldProcess($changelogPath, "Collect $($fragments.Count) changelog fragments")) {
    [IO.File]::WriteAllText($changelogPath, ($changelog -join $newline), [Text.UTF8Encoding]::new($hasBom))
    foreach ($fragment in $fragments) {
        Remove-Item -LiteralPath $fragment.FullName
    }
    Write-Host "Collected $($fragments.Count) changelog fragments into CHANGELOG.md. Review it with git diff."
} else {
    Write-Host "$($fragments.Count) changelog fragments would collect into CHANGELOG.md."
}
