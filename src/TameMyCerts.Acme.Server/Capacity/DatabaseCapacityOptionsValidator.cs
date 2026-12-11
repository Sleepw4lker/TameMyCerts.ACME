using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.Server.Capacity;

/// <summary>Refuses at startup a limit the ACME Server cannot measure against.</summary>
public sealed class DatabaseCapacityOptionsValidator : IValidateOptions<DatabaseCapacityOptions>
{
    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, DatabaseCapacityOptions options)
    {
        List<string> failures = [];

        if (options.SizeLimitBytes <= 0)
        {
            failures.Add(
                $"{DatabaseCapacityOptions.SectionName}:{nameof(DatabaseCapacityOptions.SizeLimitBytes)} " +
                $"({options.SizeLimitBytes}) must be a positive number of bytes, at most 90% of the database engine's cap. " +
                $"The default is {DatabaseCapacityOptions.DefaultSizeLimitBytes}, 90% of the Express edition's cap of " +
                $"{DatabaseCapacityOptions.ExpressEditionSizeLimitBytes}.");
        }

        if (options.WarningFraction is <= 0 or > 1 || double.IsNaN(options.WarningFraction))
        {
            failures.Add(
                $"{DatabaseCapacityOptions.SectionName}:{nameof(DatabaseCapacityOptions.WarningFraction)} " +
                $"({options.WarningFraction}) must be above 0 and at most 1: the fraction of the limit past which " +
                "an administrator is warned.");
        }

        return failures.Count is 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
