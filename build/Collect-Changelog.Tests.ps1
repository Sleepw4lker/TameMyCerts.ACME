#Requires -Version 7.6
<#
    The changelog collector's rules (build/Collect-Changelog.ps1, ADR 0127): where each fragment goes
    in CHANGELOG.md, which fragments it refuses, that -WhatIf changes nothing, and that
    -AssertCollected, the tag build's check, fails while a fragment is left. Each test runs the
    script against a fixture repository in the test drive. CI runs them in the conventions job
    beside the package upgrade's tests.
#>
BeforeDiscovery {
    Set-StrictMode -Version Latest
}

BeforeAll {
    Set-StrictMode -Version Latest

    $script:Script = Join-Path $PSScriptRoot 'Collect-Changelog.ps1'

    # The top of CHANGELOG.md and a released section, which no collection may change.
    $script:Head = "# Changelog`n`nEvery user-visible change, newest first.`n`n"
    $script:Released = "## [1.0.0] - 2026-12-12`n`nThe first release.`n`n### Fixed`n`n- An old fix.`n"

    function script:New-Fixture {
        <#
        .SYNOPSIS
        A repository in the test drive with the given CHANGELOG.md and fragments. Returns its paths.
        #>
        [CmdletBinding()]
        [OutputType([hashtable])]
        param(
            [Parameter(Mandatory)]
            [string] $Changelog,

            # File name in changelog.d to its text.
            [hashtable] $Fragments = @{},

            # Write CHANGELOG.md with a UTF-8 byte order mark.
            [switch] $Bom
        )

        $repository = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $folder = Join-Path $repository 'changelog.d'
        $null = New-Item -ItemType Directory -Path $folder
        $path = Join-Path $repository 'CHANGELOG.md'
        [IO.File]::WriteAllText($path, $Changelog, [Text.UTF8Encoding]::new($Bom.IsPresent))
        [IO.File]::WriteAllText((Join-Path $folder 'README.md'), "# changelog.d`n`nNot a fragment.`n")
        foreach ($name in $Fragments.Keys) {
            [IO.File]::WriteAllText((Join-Path $folder $name), $Fragments[$name])
        }
        return @{ Repository = $repository; Changelog = $path; Folder = $folder }
    }

    function script:Invoke-Collect {
        <#
        .SYNOPSIS
        Runs the collector against a fixture, quietly, and returns what it returned.
        #>
        [CmdletBinding()]
        [OutputType([pscustomobject])]
        param(
            [Parameter(Mandatory)]
            [hashtable] $Fixture,

            # Run with -WhatIf.
            [switch] $DryRun,

            [switch] $AssertCollected
        )

        if ($AssertCollected) {
            & $script:Script -AssertCollected -RepositoryPath $Fixture.Repository 6> $null
        } else {
            & $script:Script -WhatIf:$DryRun -RepositoryPath $Fixture.Repository 6> $null
        }
    }

    function script:Get-Changelog {
        <#
        .SYNOPSIS
        CHANGELOG.md of a fixture, exactly as it is on disk.
        #>
        [CmdletBinding()]
        [OutputType([string])]
        param(
            [Parameter(Mandatory)]
            [hashtable] $Fixture
        )

        return [IO.File]::ReadAllText($Fixture.Changelog, [Text.UTF8Encoding]::new($false))
    }

    function script:Get-FragmentName {
        <#
        .SYNOPSIS
        The files left in a fixture's changelog.d, its README included.
        #>
        [CmdletBinding()]
        [OutputType([string])]
        param(
            [Parameter(Mandatory)]
            [hashtable] $Fixture
        )

        return @(Get-ChildItem -LiteralPath $Fixture.Folder -File | ForEach-Object { $_.Name } | Sort-Object)
    }
}

Describe 'The changelog collector' {
    It 'puts a fragment after the entries of its existing section and deletes it' {
        $changelog = ("$Head## [Unreleased]`n`n### Changed`n`n- A change.`n`n" +
            "### Fixed`n`n- A fix,`n  wrapped.`n`n$Released")
        $fixture = New-Fixture -Changelog $changelog -Fragments @{ '1900-save.fixed.md' = "- A failed save stops.`n" }

        $result = Invoke-Collect -Fixture $fixture

        $expected = "$Head## [Unreleased]`n`n### Changed`n`n- A change.`n`n### Fixed`n`n- A fix,`n  wrapped.`n" +
        "- A failed save stops.`n`n$Released"
        Get-Changelog -Fixture $fixture | Should -BeExactly $expected
        Get-FragmentName -Fixture $fixture | Should -Be @('README.md')
        $result.Fragment | Should -Be '1900-save.fixed.md'
        $result.Section | Should -Be 'Fixed'
    }

    It 'creates a missing section in its place in Keep a Changelog''s order' {
        $changelog = "$Head## [Unreleased]`n`n### Added`n`n- A feature.`n`n### Fixed`n`n- A fix.`n`n$Released"
        $fixture = New-Fixture -Changelog $changelog -Fragments @{
            '7-old-setting.deprecated.md' = "- A deprecation.`n"
            '8-tls.security.md'           = "- A hardening.`n"
        }

        $null = Invoke-Collect -Fixture $fixture

        $expected = "$Head## [Unreleased]`n`n### Added`n`n- A feature.`n`n### Deprecated`n`n- A deprecation.`n`n" +
        "### Fixed`n`n- A fix.`n`n### Security`n`n- A hardening.`n`n$Released"
        Get-Changelog -Fixture $fixture | Should -BeExactly $expected
    }

    It 'creates [Unreleased] above the newest release when it is missing' {
        $fixture = New-Fixture -Changelog "$Head$Released" -Fragments @{ '7-x.changed.md' = "- A change.`n" }

        $null = Invoke-Collect -Fixture $fixture

        Get-Changelog -Fixture $fixture |
            Should -BeExactly "$Head## [Unreleased]`n`n### Changed`n`n- A change.`n`n$Released"
    }

    It 'orders several fragments of one section by file name' {
        $changelog = "$Head## [Unreleased]`n`n### Fixed`n`n- Already there.`n`n$Released"
        $fixture = New-Fixture -Changelog $changelog -Fragments @{
            '200-b.fixed.md'  = "- Second.`n"
            '1000-c.fixed.md' = "- First, as 1000 sorts before 200 by name.`n"
            '200-a.fixed.md'  = "- Between.`n"
        }

        $result = Invoke-Collect -Fixture $fixture

        $expected = "$Head## [Unreleased]`n`n### Fixed`n`n- Already there.`n" +
        "- First, as 1000 sorts before 200 by name.`n" +
        "- Between.`n- Second.`n`n$Released"
        Get-Changelog -Fixture $fixture | Should -BeExactly $expected
        $result.Fragment | Should -Be @('1000-c.fixed.md', '200-a.fixed.md', '200-b.fixed.md')
    }

    It 'collects a fragment of several entries, with their continuation lines, and drops blank edges' {
        $fixture = New-Fixture -Changelog "$Head$Released" -Fragments @{
            '7-two.added.md' = "`n- The first entry,`n  wrapped once.  `n- The second entry.`n`n`n"
        }

        $null = Invoke-Collect -Fixture $fixture

        $expected = "$Head## [Unreleased]`n`n### Added`n`n- The first entry,`n  wrapped once.`n" +
        "- The second entry.`n`n$Released"
        Get-Changelog -Fixture $fixture | Should -BeExactly $expected
    }

    It 'leaves the released sections alone, even one with the same section' {
        $fixture = New-Fixture -Changelog "$Head$Released" -Fragments @{ '7-x.fixed.md' = "- A new fix.`n" }

        $null = Invoke-Collect -Fixture $fixture

        $text = Get-Changelog -Fixture $fixture
        $text | Should -BeExactly "$Head## [Unreleased]`n`n### Fixed`n`n- A new fix.`n`n$Released"
        @($text -split "`n" | Where-Object { $_ -eq '- An old fix.' }) | Should -HaveCount 1
    }

    It 'keeps CRLF line endings and a byte order mark' {
        $changelog = "$Head## [Unreleased]`n`n### Fixed`n`n- A fix.`n`n$Released" -replace "`n", "`r`n"
        $fixture = New-Fixture -Changelog $changelog -Bom -Fragments @{ '7-x.fixed.md' = "- A new fix.`n" }

        $null = Invoke-Collect -Fixture $fixture

        $bytes = [IO.File]::ReadAllBytes($fixture.Changelog)
        $bytes[0..2] | Should -Be @(0xEF, 0xBB, 0xBF)
        $expected = "$Head## [Unreleased]`n`n### Fixed`n`n- A fix.`n- A new fix.`n`n$Released" -replace "`n", "`r`n"
        [Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3) | Should -BeExactly $expected
    }

    It 'writes no byte order mark when the file had none' {
        $fixture = New-Fixture -Changelog "$Head$Released" -Fragments @{ '7-x.fixed.md' = "- A new fix.`n" }

        $null = Invoke-Collect -Fixture $fixture

        [IO.File]::ReadAllBytes($fixture.Changelog)[0] | Should -Be ([byte][char]'#')
    }

    It 'refuses <Case> and changes nothing' -ForEach @(
        @{
            Case  = 'an unknown section'
            Name  = '7-x.bugfix.md'
            Text  = "- Misfiled.`n"
            Fault = "*7-x.bugfix.md: 'bugfix' is not a section*"
        }
        @{
            Case  = 'a name without an issue'
            Name  = 'save-fix.fixed.md'
            Text  = "- A fix.`n"
            Fault = '*save-fix.fixed.md: not named*'
        }
        @{
            Case  = 'a name in capitals'
            Name  = '7-Save.fixed.md'
            Text  = "- A fix.`n"
            Fault = '*7-Save.fixed.md: not named*'
        }
        @{
            Case  = 'a text file'
            Name  = '7-x.fixed.txt'
            Text  = "- A fix.`n"
            Fault = '*7-x.fixed.txt: not named*'
        }
        @{
            Case  = 'an empty fragment'
            Name  = '7-x.fixed.md'
            Text  = "`n  `n"
            Fault = '*7-x.fixed.md: empty*'
        }
        @{
            Case  = 'a fragment that is not an entry'
            Name  = '7-x.fixed.md'
            Text  = "A fix.`n"
            Fault = '*7-x.fixed.md:1: the first line is not an entry*'
        }
        @{
            Case  = 'an entry indented by one space'
            Name  = '7-x.fixed.md'
            Text  = "- A fix,`n wrapped.`n"
            Fault = '*7-x.fixed.md:2: neither an entry*'
        }
        @{
            Case  = 'a heading'
            Name  = '7-x.fixed.md'
            Text  = "### Fixed`n- A fix.`n"
            Fault = '*7-x.fixed.md:1: the first line is not an entry*'
        }
        @{
            Case  = 'a blank line between entries'
            Name  = '7-x.fixed.md'
            Text  = "- One.`n`n- Two.`n"
            Fault = '*7-x.fixed.md:2: a blank line*'
        }
        @{
            Case  = 'a typographic character'
            Name  = '7-x.fixed.md'
            Text  = "- A fix `u{2014} at last.`n"
            Fault = '*7-x.fixed.md:1:9: U+2014 EM DASH*'
        }
        @{
            Case  = 'an invisible character'
            Name  = '7-x.fixed.md'
            Text  = "- A`u{00A0}fix.`n"
            Fault = '*7-x.fixed.md:1:4: U+00A0 NO-BREAK SPACE*'
        }
    ) {
        $changelog = "$Head## [Unreleased]`n`n### Fixed`n`n- A fix.`n`n$Released"
        $fragments = @{ '1-good.fixed.md' = "- A good one.`n"; $Name = $Text }
        $fixture = New-Fixture -Changelog $changelog -Fragments $fragments

        { Invoke-Collect -Fixture $fixture } | Should -Throw $Fault

        Get-Changelog -Fixture $fixture | Should -BeExactly $changelog
        Get-FragmentName -Fixture $fixture | Should -Be (@('1-good.fixed.md', 'README.md', $Name) | Sort-Object)
    }

    It 'accepts accented letters and the allowed symbols' {
        $fixture = New-Fixture -Changelog "$Head$Released" -Fragments @{
            '7-x.fixed.md' = "- Grüße from the café, `u{00A7} 4, 20 `u{20AC}.`n"
        }

        $null = Invoke-Collect -Fixture $fixture

        Get-Changelog -Fixture $fixture | Should -BeLike "*- Grüße from the café, `u{00A7} 4, 20 `u{20AC}.*"
    }

    It 'reports every fault of every fragment at once' {
        $fixture = New-Fixture -Changelog "$Head$Released" -Fragments @{
            '7-x.bugfix.md' = "- Misfiled.`n"
            '8-y.fixed.md'  = "`n"
        }

        { Invoke-Collect -Fixture $fixture } | Should -Throw '2 faults*7-x.bugfix.md*8-y.fixed.md: empty*'
    }

    It 'changes nothing with -WhatIf, and still checks every fragment' {
        $changelog = "$Head## [Unreleased]`n`n### Fixed`n`n- A fix.`n`n$Released"
        $fixture = New-Fixture -Changelog $changelog -Fragments @{ '7-x.fixed.md' = "- Another fix.`n" }

        $result = Invoke-Collect -Fixture $fixture -DryRun

        Get-Changelog -Fixture $fixture | Should -BeExactly $changelog
        Get-FragmentName -Fixture $fixture | Should -Be @('7-x.fixed.md', 'README.md')
        $result.Fragment | Should -Be '7-x.fixed.md'

        $bad = New-Fixture -Changelog $changelog -Fragments @{ '7-x.bugfix.md' = "- Misfiled.`n" }
        { Invoke-Collect -Fixture $bad -DryRun } | Should -Throw '*7-x.bugfix.md*'
    }

    It 'ignores the README of changelog.d and does nothing when there is no fragment' {
        $changelog = "$Head$Released"
        $fixture = New-Fixture -Changelog $changelog

        $result = Invoke-Collect -Fixture $fixture

        $result | Should -BeNullOrEmpty
        Get-Changelog -Fixture $fixture | Should -BeExactly $changelog
        Get-FragmentName -Fixture $fixture | Should -Be @('README.md')
    }
}

Describe 'The tag build''s check' {
    It 'passes when only the README is left in changelog.d' {
        $fixture = New-Fixture -Changelog "$Head$Released"

        { Invoke-Collect -Fixture $fixture -AssertCollected } | Should -Not -Throw
    }

    It 'fails while a fragment is left, and names it' {
        $fixture = New-Fixture -Changelog "$Head$Released" -Fragments @{ '7-x.fixed.md' = "- A fix.`n" }

        { Invoke-Collect -Fixture $fixture -AssertCollected } |
            Should -Throw '1 changelog fragments are not collected*7-x.fixed.md*'
    }

    It 'fails on a file that is not a well-formed fragment as well' {
        $fixture = New-Fixture -Changelog "$Head$Released" -Fragments @{ 'notes.txt' = "x`n" }

        { Invoke-Collect -Fixture $fixture -AssertCollected } | Should -Throw '*notes.txt*'
    }
}
