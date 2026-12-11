using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Logging;

namespace TameMyCerts.Acme.Server.Tests.Logging;

/// <summary>A Diagnostic Log that could not be written or bounded fails at startup, where an administrator is watching.</summary>
public sealed class DiagnosticLogOptionsValidatorTests
{
    private static ValidateOptionsResult Validate(DiagnosticLogOptions options) =>
        new DiagnosticLogOptionsValidator().Validate(null, options);

    [Fact]
    public void The_defaults_put_ten_files_of_ten_megabytes_under_program_data_not_beside_the_binaries()
    {
        DiagnosticLogOptions options = new();

        Assert.EndsWith(Path.Combine("TameMyCerts", "ACME-Server", "logs"), options.Directory);
        Assert.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), options.Directory);
        Assert.Equal(10L * 1024 * 1024, options.FileSizeLimitBytes);
        Assert.Equal(31, options.RetainedFileCountLimit);
        Assert.Equal(620L * 1024 * 1024, options.WorstCaseFootprintBytes);
        Assert.True(Validate(options).Succeeded);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void A_missing_directory_is_refused(string directory)
    {
        ValidateOptionsResult result = Validate(new DiagnosticLogOptions { Directory = directory });

        Assert.True(result.Failed);
        Assert.Contains("Acme:DiagnosticLog:Directory is required", Assert.Single(result.Failures));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void A_file_size_that_is_not_positive_is_refused(long fileSizeLimitBytes)
    {
        ValidateOptionsResult result = Validate(new DiagnosticLogOptions { FileSizeLimitBytes = fileSizeLimitBytes });

        Assert.True(result.Failed);
        Assert.Equal(
            $"Acme:DiagnosticLog:FileSizeLimitBytes ({fileSizeLimitBytes}) must be a positive number of bytes: the size at which a file rolls.",
            Assert.Single(result.Failures!));
    }

    [Fact]
    public void The_default_retention_is_fourteen_days()
    {
        Assert.Equal(14, new DiagnosticLogOptions().RetainedDays);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-3)]
    public void Retained_days_below_one_are_refused(int retainedDays)
    {
        ValidateOptionsResult result = Validate(new DiagnosticLogOptions { RetainedDays = retainedDays });

        Assert.True(result.Failed);
        Assert.Contains("Acme:DiagnosticLog:RetainedDays", Assert.Single(result.Failures));
    }

    [Theory]
    [InlineData(3651)]
    [InlineData(1_000_000)]
    [InlineData(int.MaxValue)]
    public void Retained_days_beyond_ten_years_are_refused(int retainedDays)
    {
        // Accepted, a million days put the sweep's cutoff before year 1 and int.MaxValue overflowed
        // TimeSpan: the start failed, or every sweep did.
        ValidateOptionsResult result = Validate(new DiagnosticLogOptions { RetainedDays = retainedDays });

        Assert.Equal(
            $"Acme:DiagnosticLog:RetainedDays ({retainedDays}) must be between 1 and 3650: how many days a file is kept after its last write.",
            Assert.Single(result.Failures!));
    }

    [Fact]
    public void One_day_is_the_shortest_retention_accepted()
    {
        Assert.True(Validate(new DiagnosticLogOptions { RetainedDays = 1 }).Succeeded);
    }

    [Fact]
    public void Ten_years_is_the_longest_retention_accepted()
    {
        Assert.True(Validate(new DiagnosticLogOptions { RetainedDays = 3650 }).Succeeded);
    }

    [Fact]
    public void A_retained_count_below_one_is_refused_and_every_failure_is_reported_together()
    {
        ValidateOptionsResult result = Validate(new DiagnosticLogOptions { RetainedFileCountLimit = 0, FileSizeLimitBytes = 0, Directory = "" });

        Assert.True(result.Failed);
        Assert.Equal(3, result.Failures!.Count());
        Assert.Contains(
            "Acme:DiagnosticLog:RetainedFileCountLimit (0) must be at least 1: how many files are kept, the current one included.",
            result.Failures!);
    }
}
