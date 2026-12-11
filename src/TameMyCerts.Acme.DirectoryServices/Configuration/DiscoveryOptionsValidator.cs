using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.DirectoryServices.Configuration;

/// <summary>Refuses at startup discovery configuration that cannot mean what an administrator intended.</summary>
public sealed class DiscoveryOptionsValidator : IValidateOptions<DiscoveryOptions>
{
    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, DiscoveryOptions options) =>
        options.RefreshInterval <= TimeSpan.Zero
            ? ValidateOptionsResult.Fail(
                $"{DiscoveryOptions.SectionName}:{nameof(DiscoveryOptions.RefreshInterval)} must be positive; " +
                $"'{options.RefreshInterval}' is not.")
            : ValidateOptionsResult.Success;
}
