@{
    RootModule           = 'TestTiers.psm1'
    ModuleVersion        = '1.0.0'
    GUID                 = '5d0f3c1e-8a2b-4e7f-9c61-2b7a4d9e0f13'
    Author               = 'TameMyCerts ACME contributors'
    CompanyName          = 'TameMyCerts ACME contributors'
    Copyright            = 'Copyright (c) Uwe Gradenegger'
    Description          = 'The LocalDB instance and the test executables the build scripts of the test tiers share.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')

    FunctionsToExport    = @(
        'Get-LocalDbConnectionString'
        'Get-ProjectExecutable'
        'Get-TestExecutable'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
}
