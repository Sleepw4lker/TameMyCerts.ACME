using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.Server.Logging;

/// <summary>Refuses at startup a Diagnostic Log that could not be written or bounded.</summary>
public sealed class DiagnosticLogOptionsValidator : IValidateOptions<DiagnosticLogOptions>
{
    /// <summary>The longest retention accepted: ten years, far beyond any a log holding personal data should have.</summary>
    public const int MaximumRetainedDays = 3650;

    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, DiagnosticLogOptions options)
    {
        List<string> failures = [];

        if (string.IsNullOrWhiteSpace(options.Directory))
        {
            failures.Add($"{DiagnosticLogOptions.SectionName}:{nameof(DiagnosticLogOptions.Directory)} is required: where the rolling files go.");
        }

        if (options.FileSizeLimitBytes <= 0)
        {
            failures.Add(
                $"{DiagnosticLogOptions.SectionName}:{nameof(DiagnosticLogOptions.FileSizeLimitBytes)} ({options.FileSizeLimitBytes}) " +
                "must be a positive number of bytes: the size at which a file rolls.");
        }

        if (options.RetainedFileCountLimit < 1)
        {
            failures.Add(
                $"{DiagnosticLogOptions.SectionName}:{nameof(DiagnosticLogOptions.RetainedFileCountLimit)} ({options.RetainedFileCountLimit}) " +
                "must be at least 1: how many files are kept, the current one included.");
        }

        // The upper bound keeps "now minus the retained days" a date, in the sweep and in the
        // file sink: a few extra digits typed by mistake failed the start, or every sweep.
        if (options.RetainedDays is < 1 or > MaximumRetainedDays)
        {
            failures.Add(
                $"{DiagnosticLogOptions.SectionName}:{nameof(DiagnosticLogOptions.RetainedDays)} ({options.RetainedDays}) " +
                $"must be between 1 and {MaximumRetainedDays}: how many days a file is kept after its last write.");
        }

        return failures.Count is 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
