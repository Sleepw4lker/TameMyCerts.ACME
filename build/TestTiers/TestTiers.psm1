#Requires -Version 5.1
<#
    What the build scripts of the test tiers share (#1524): the LocalDB instance that
    build/Test-SqlServer.ps1 and build/Measure-DatabaseFootprint.ps1 run on when no connection string
    is given, and where a project's executable is built, which build/Test-SqlServer.ps1 -NoBuild looks
    for and build/Build-ElevatedTiersBundle.ps1 packs for the lab. One copy of each rule, so that the
    bundle cannot hold one set of files while the SQL Server tier looks for another.

    It runs under Windows PowerShell 5.1 (build/Test-SqlServer.ps1 on the lab's ACME Host) and
    PowerShell 7.6, so it uses nothing the older edition lacks. Its public surface is
    FunctionsToExport in TestTiers.psd1.
#>

Set-StrictMode -Version Latest

# The target framework of every project (Directory.Build.props).
$DefaultTargetFramework = 'net10.0-windows'

function Get-LocalDbConnectionString {
    <#
    .SYNOPSIS
    Creates the LocalDB instance if it does not exist, starts it, and returns a connection string to it.

    .DESCRIPTION
    SqlLocalDB.exe is taken from the path, or, since a LocalDB just installed is not on the path of a
    shell started before, from where its installer puts it under Program Files. When creating the
    instance fails because another job of the same account created it between the check and the
    create, the instance is used as it is.

    .EXAMPLE
    $ConnectionString = Get-LocalDbConnectionString -InstanceName 'TameMyCertsAcmeTests'
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
        Justification = 'Its callers are entry-point scripts, whose console output is the run log.')]
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The LocalDB instance.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $InstanceName
    )

    $sqllocaldb = (Get-Command -Name sqllocaldb -ErrorAction SilentlyContinue).Source
    if (-not $sqllocaldb) {
        $search = @{
            Path        = Join-Path -Path $env:ProgramFiles -ChildPath 'Microsoft SQL Server'
            Filter      = 'SqlLocalDB.exe'
            Recurse     = $true
            ErrorAction = 'SilentlyContinue'
        }
        $sqllocaldb = Get-ChildItem @search |
            Sort-Object -Property FullName -Descending |
            Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $sqllocaldb) {
        $message = 'SQL Server Express LocalDB is not installed and no -ConnectionString was given. ' +
        'Install it (for example: choco install sqllocaldb) or point at a server.'
        $PSCmdlet.ThrowTerminatingError((Get-TestTierErrorRecord -Message $message -Id 'LocalDbNotInstalled'))
    }

    $existing = & $sqllocaldb info 2>$null
    if ($existing -notcontains $InstanceName) {
        Write-Host "Creating LocalDB instance $InstanceName..." -ForegroundColor Cyan
        $created = & $sqllocaldb create $InstanceName 2>&1
        if ($LASTEXITCODE -ne 0) {
            # Another job of the same account may have created it between the check and the create.
            $existing = & $sqllocaldb info 2>$null
            if ($existing -notcontains $InstanceName) {
                $message = "Creating LocalDB instance $InstanceName failed: $created"
                $PSCmdlet.ThrowTerminatingError((Get-TestTierErrorRecord -Message $message -Id 'LocalDbCreateFailed'))
            }
            Write-Host "LocalDB instance $InstanceName was created concurrently; using it." -ForegroundColor Cyan
        }
    }

    $null = & $sqllocaldb start $InstanceName
    if ($LASTEXITCODE -ne 0) {
        $message = "Starting LocalDB instance $InstanceName failed."
        $PSCmdlet.ThrowTerminatingError((Get-TestTierErrorRecord -Message $message -Id 'LocalDbStartFailed'))
    }

    "Server=(localdb)\$InstanceName;Integrated Security=true;Encrypt=false"
}

function Get-ProjectExecutable {
    <#
    .SYNOPSIS
    Where a project's executable is built: bin/<configuration>/<framework>/<project>.exe beside the project.

    .EXAMPLE
    Get-ProjectExecutable -Project ./build/AuditChannel/AuditChannelTool/AuditChannelTool.csproj -Configuration Release
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        # The project file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Project,

        # The build configuration.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Configuration,

        # The target framework.
        [ValidateNotNullOrEmpty()]
        [string] $TargetFramework = $DefaultTargetFramework
    )

    $name = [IO.Path]::GetFileNameWithoutExtension($Project)
    $output = Join-Path -Path (Split-Path -Parent $Project) -ChildPath "bin/$Configuration/$TargetFramework"

    [pscustomobject]@{
        Name       = $name
        Project    = $Project
        Output     = $output
        Executable = Join-Path -Path $output -ChildPath "$name.exe"
    }
}

function Get-TestExecutable {
    <#
    .SYNOPSIS
    The test projects of a working tree, each with where its executable is built.

    .DESCRIPTION
    A test project is a folder under tests/ that holds a project file of its own name. Each is
    returned as Get-ProjectExecutable returns it. A working tree with none is an error.

    .EXAMPLE
    Get-TestExecutable -Repository (Split-Path -Parent $PSScriptRoot) -Configuration Release
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        # The working tree.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Repository,

        # The build configuration.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Configuration,

        # The target framework.
        [ValidateNotNullOrEmpty()]
        [string] $TargetFramework = $DefaultTargetFramework
    )

    $tests = Join-Path -Path $Repository -ChildPath 'tests'
    $projects = @(Get-ChildItem -LiteralPath $tests -Directory |
            ForEach-Object -Process { Join-Path -Path $_.FullName -ChildPath "$($_.Name).csproj" } |
            Where-Object -FilterScript { Test-Path -LiteralPath $_ })
    if ($projects.Count -eq 0) {
        $message = "No test project was found under $tests."
        $PSCmdlet.ThrowTerminatingError((Get-TestTierErrorRecord -Message $message -Id 'NoTestProject'))
    }

    foreach ($project in $projects) {
        Get-ProjectExecutable -Project $project -Configuration $Configuration -TargetFramework $TargetFramework
    }
}

function Get-TestTierErrorRecord {
    <#
    .SYNOPSIS
    An error record for $PSCmdlet.ThrowTerminatingError, so that the error points at the caller.
    #>
    [CmdletBinding()]
    [OutputType([Management.Automation.ErrorRecord])]
    param (
        [Parameter(Mandatory)]
        [string] $Message,

        [Parameter(Mandatory)]
        [string] $Id
    )

    New-Object -TypeName Management.Automation.ErrorRecord -ArgumentList @(
        (New-Object -TypeName InvalidOperationException -ArgumentList $Message)
        $Id
        [Management.Automation.ErrorCategory]::InvalidOperation
        $null
    )
}
