@{
    RootModule           = 'SbomTable.psm1'
    ModuleVersion        = '1.0.0'
    GUID                 = '5f0f7a52-3c1e-4c8b-9d6a-2e4b7a1c9e30'
    Author               = 'TameMyCerts ACME contributors'
    CompanyName          = 'TameMyCerts ACME contributors'
    Copyright            = 'Copyright (c) Uwe Gradenegger'
    Description          = 'The layout of the Software Bill of Materials table, for its writer and its reader.'
    PowerShellVersion    = '7.6'
    CompatiblePSEditions = @('Core')

    FunctionsToExport    = @(
        'ConvertTo-SbomDocument'
        'Get-SbomRow'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
}
