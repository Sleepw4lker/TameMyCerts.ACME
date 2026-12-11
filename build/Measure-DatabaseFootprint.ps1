#Requires -Version 7.6
<#
.SYNOPSIS
    Measures what each row of the ACME Server's database costs on SQL Server, row and indexes together.

.DESCRIPTION
    The sizing guidance in docs/operations/database-sizing.md is measured with this, not estimated.
    It creates a database of its own on SQL Server Express LocalDB (or the server a connection string
    names), applies the migrations the installer applies, and seeds it through the ACME Server's own
    stores with Issuance Records of a typical shape: two DNS Identifiers, a two-tier chain, the cache
    still holding the certificate. The Accounts, Orders, Authorizations and Challenges they imply are
    seeded with them: one Account for every ten records, and an Order of two Authorizations with three
    Challenges each, one of them valid, and a nonce for every record.

    It then reports, per table, the rows, the 8 KB pages of every index and allocation unit, and the
    bytes per row that makes, from sys.dm_db_index_physical_stats, followed by the leaf level of each
    index with its average record size and how full its pages are. It does so twice, each time in a
    database of its own that is dropped afterwards: once with every chain still cached, as an
    Issuance Record stands for the first days after issuance, and once with none cached, as it stands
    for the rest of its life after the cache sweep.

    The seeding runs as a file-based C# program (DatabaseFootprint/DatabaseFootprint.cs) against the
    working tree's persistence project, so the same script measures any commit it is copied onto.

.EXAMPLE
    ./build/Measure-DatabaseFootprint.ps1

    Seeds 10,000 Issuance Records on the LocalDB instance the SQL Server test tier uses.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Entry-point script: its console output is the report.')]
[CmdletBinding()]
param(
    # How many Issuance Records to seed.
    [ValidateRange(1, 1000000)]
    [int] $IssuanceRecordCount = 10000,

    # A connection string to a server the script may create and drop a database on. The database it
    # names is ignored. Defaults to a LocalDB instance.
    [string] $ConnectionString = '',

    # The LocalDB instance to use when no connection string is given.
    [string] $InstanceName = 'TameMyCertsAcmeTests'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath 'TestTiers/TestTiers.psd1') -Force

if (-not $ConnectionString) {
    $ConnectionString = Get-LocalDbConnectionString -InstanceName $InstanceName
}

$program = Join-Path -Path $PSScriptRoot -ChildPath 'DatabaseFootprint/DatabaseFootprint.cs'

Write-Host "Seeding $IssuanceRecordCount Issuance Records..." -ForegroundColor Cyan

dotnet run --file $program -- $ConnectionString $IssuanceRecordCount
if ($LASTEXITCODE -ne 0) { throw 'Measuring the database footprint failed.' }
