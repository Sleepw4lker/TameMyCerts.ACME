using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.Server.Administration;

/// <summary>
/// Holds the client failure threshold to the range it makes sense in: zero would raise a condition
/// for a client that never failed, and beyond ten a daily client would be failing for weeks before
/// anyone heard of it.
/// </summary>
public sealed class AdminEventOptionsValidator : IValidateOptions<AdminEventOptions>
{
    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, AdminEventOptions options) =>
        options.ClientFailuresInARow is < AdminEventOptions.MinimumClientFailuresInARow or > AdminEventOptions.MaximumClientFailuresInARow
            ? ValidateOptionsResult.Fail(
                $"{AdminEventOptions.SectionName}:{nameof(AdminEventOptions.ClientFailuresInARow)} ({options.ClientFailuresInARow}) must be between " +
                $"{AdminEventOptions.MinimumClientFailuresInARow} and {AdminEventOptions.MaximumClientFailuresInARow}: how many terminal failures in a row " +
                "of the same Account and Identifier, or Certificate Template, are a client that keeps failing.")
            : ValidateOptionsResult.Success;
}
