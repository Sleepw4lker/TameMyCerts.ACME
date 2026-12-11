#Requires -Version 7.6
<#
    The layout of the generated table in the Software Bill of Materials
    (docs/operations/software-bill-of-materials.md), defined once for the script that writes it
    (build/Update-Sbom.ps1) and the licence gate that reads it back (build/Test-Licences.ps1, ADR 0074):
    the markers it sits between, its columns in order, and how a cell escapes a pipe. A column added
    or moved here moves in the writer and the reader together, so the gate never reads the wrong
    column. Its public surface is FunctionsToExport in SbomTable.psd1.
#>

Set-StrictMode -Version Latest

$script:BeginMarker = '<!-- sbom:begin -->'
$script:EndMarker = '<!-- sbom:end -->'

# Each column of the table, in order: its header, and the property of a package that fills it.
$script:Columns = @(
    [pscustomobject]@{ Header = 'Package'; Property = 'Id' }
    [pscustomobject]@{ Header = 'Vendor'; Property = 'Vendor' }
    [pscustomobject]@{ Header = 'Version'; Property = 'Version' }
    [pscustomobject]@{ Header = 'Licence'; Property = 'Licence' }
    [pscustomobject]@{ Header = 'Direct or transitive'; Property = 'Relationship' }
)

function ConvertTo-TableCell {
    <#
    .SYNOPSIS
    Escapes text for use in a Markdown table cell.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        # The text to escape.
        [Parameter(Mandatory)]
        [string] $Text
    )

    $Text.Trim().Replace('|', '\|')
}

function ConvertTo-SbomDocument {
    <#
    .SYNOPSIS
    Returns the Software Bill of Materials with its generated table replaced by one listing the packages.

    .DESCRIPTION
    Writes a row per package, in the order given, between the sbom markers of the document's text, and
    leaves the text around them as it is. Each package has the properties Id, Vendor, Version, Licence
    and Relationship. Line endings in the result are LF.

    .EXAMPLE
    $updated = ConvertTo-SbomDocument -Text $text -Package $rows -Path $document
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        # The document's text.
        [Parameter(Mandatory)]
        [string] $Text,

        # The packages to list, in the order of the table.
        [Parameter(Mandatory)]
        [object[]] $Package,

        # The document's path, named when its markers are missing.
        [Parameter(Mandatory)]
        [string] $Path
    )

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('| ' + (@($script:Columns | ForEach-Object { $_.Header }) -join ' | ') + ' |')
    $lines.Add('|' + ('---|' * $script:Columns.Count))
    foreach ($row in $Package) {
        $cells = $script:Columns | ForEach-Object { ConvertTo-TableCell -Text $row.($_.Property) }
        $lines.Add('| ' + ($cells -join ' | ') + ' |')
    }
    $table = $lines -join "`n"

    $normalised = $Text.Replace("`r`n", "`n")
    $begin = $normalised.IndexOf($script:BeginMarker, [StringComparison]::Ordinal)
    $end = $normalised.IndexOf($script:EndMarker, [StringComparison]::Ordinal)
    if ($begin -lt 0 -or $end -lt $begin) {
        throw "$Path must contain $($script:BeginMarker) followed by $($script:EndMarker)."
    }

    $head = $normalised.Substring(0, $begin + $script:BeginMarker.Length)
    $tail = $normalised.Substring($end)
    $head + "`n`n" + $table + "`n`n" + $tail
}

function Get-SbomRow {
    <#
    .SYNOPSIS
    Returns the rows of the generated table in the Software Bill of Materials.

    .DESCRIPTION
    Each row has the properties Id, Vendor, Version, Licence and Relationship, unescaped.

    .EXAMPLE
    $rows = Get-SbomRow -Path ./docs/operations/software-bill-of-materials.md
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        # The Software Bill of Materials.
        [Parameter(Mandatory)]
        [string] $Path
    )

    $text = (Get-Content -LiteralPath $Path -Raw).Replace("`r`n", "`n")
    $begin = $text.IndexOf($script:BeginMarker, [StringComparison]::Ordinal)
    $end = $text.IndexOf($script:EndMarker, [StringComparison]::Ordinal)
    if ($begin -lt 0 -or $end -lt $begin) { throw "$Path has no generated table between its sbom markers." }

    $header = $script:Columns[0].Header
    $rows = foreach ($line in $text.Substring($begin, $end - $begin) -split "`n") {
        # A cell never holds an unescaped pipe (ConvertTo-TableCell escapes them), and the header and
        # the rule beneath it start with something other than a package id.
        if ($line -notmatch '^\|') { continue }
        $cells = @(($line.Trim().Trim('|') -split '(?<!\\)\|') | ForEach-Object { $_.Trim().Replace('\|', '|') })
        if ($cells.Count -ne $script:Columns.Count -or $cells[0] -eq $header -or $cells[0] -match '^-+$') {
            continue
        }
        $row = [ordered]@{}
        for ($index = 0; $index -lt $script:Columns.Count; $index++) {
            $row[$script:Columns[$index].Property] = $cells[$index]
        }
        [pscustomobject] $row
    }

    @($rows)
}
