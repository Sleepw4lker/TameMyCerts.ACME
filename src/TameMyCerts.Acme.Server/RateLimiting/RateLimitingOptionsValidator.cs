using System.Globalization;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Server.RateLimiting;

/// <summary>Refuses at startup a limit that would either admit nothing or never reset.</summary>
public sealed class RateLimitingOptionsValidator : IValidateOptions<RateLimitingOptions>
{
    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, RateLimitingOptions options)
    {
        List<string> failures = [];

        foreach ((string policy, RateLimitPolicyOptions limit) in new[]
                 {
                     (nameof(options.NewAccount), options.NewAccount),
                     (nameof(options.Nonce), options.Nonce),
                     (nameof(options.CertificateRetrieval), options.CertificateRetrieval),
                     (nameof(options.NewOrder), options.NewOrder),
                     (nameof(options.NewOrderIdentifiers), options.NewOrderIdentifiers),
                     (nameof(options.ChallengeAttempt), options.ChallengeAttempt),
                     (nameof(options.FailedValidation), options.FailedValidation),
                     (nameof(options.KeyChange), options.KeyChange),
                     (nameof(options.VerificationFailure), options.VerificationFailure),
                     (nameof(options.RevocationRefusal), options.RevocationRefusal),
                 })
        {
            if (limit.PermitLimit < 1)
            {
                failures.Add($"{RateLimitingOptions.SectionName}:{policy}:PermitLimit must be at least 1.");
            }

            if (limit.Window <= TimeSpan.Zero)
            {
                failures.Add($"{RateLimitingOptions.SectionName}:{policy}:Window must be positive.");
            }
        }

        // A maximal Order takes as many permits as it has Identifiers, all at once, so a budget
        // below that count could never place one from any address.
        if (options.NewOrderIdentifiers.PermitLimit < Order.MaximumIdentifiers)
        {
            failures.Add(
                $"{RateLimitingOptions.SectionName}:{nameof(options.NewOrderIdentifiers)}:PermitLimit is " +
                $"{options.NewOrderIdentifiers.PermitLimit.ToString(CultureInfo.InvariantCulture)} but must be at least " +
                $"{Order.MaximumIdentifiers.ToString(CultureInfo.InvariantCulture)}, the most Identifiers one Order may name; " +
                "a lower budget would refuse a maximal Order from every address.");
        }

        // Zero switches the duplicate certificate limit off, so only a negative count is wrong; the
        // window is held to the same standard whether the limit is on or not, so that switching it
        // on later cannot surprise.
        DuplicateCertificateLimitOptions duplicates = options.DuplicateCertificate;

        if (duplicates.Count < 0)
        {
            failures.Add(
                $"{RateLimitingOptions.SectionName}:{nameof(options.DuplicateCertificate)}:Count must be 0 (off) or more.");
        }

        if (duplicates.Window <= TimeSpan.Zero)
        {
            failures.Add(
                $"{RateLimitingOptions.SectionName}:{nameof(options.DuplicateCertificate)}:Window must be positive.");
        }

        return failures.Count is 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
