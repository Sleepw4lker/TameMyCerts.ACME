using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Refuses at startup a threshold that would make the readiness report meaningless, and a range
/// of callers that is not one.
/// </summary>
public sealed class HealthOptionsValidator : IValidateOptions<HealthOptions>
{
    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, HealthOptions options)
    {
        List<string> failures = [];

        Require(
            options.DiscoveryStalenessThreshold,
            nameof(HealthOptions.DiscoveryStalenessThreshold),
            "how old the last known good view of Active Directory may be before readiness calls discovery stale");
        Require(
            options.AuditChannelMinimumRetention,
            nameof(HealthOptions.AuditChannelMinimumRetention),
            "how far back the audit channel is expected to reach before the Readiness Report reports Wrap Pressure");
        Require(
            options.CertificationAuthorityProbeInterval,
            nameof(HealthOptions.CertificationAuthorityProbeInterval),
            "how often each Certification Authority is reached with the connect-only probe");
        Require(
            options.RequestAgentCertificateExpiryWarning,
            nameof(HealthOptions.RequestAgentCertificateExpiryWarning),
            "how long before a Request Agent Certificate expires readiness starts reporting it");

        // The same reading of a CIDR range as the Validation engine's, '10.1/16' refused alike;
        // the list itself is unrelated to its outbound ones.
        if (!NetworkRangeList.TryParse(options.PermittedReadinessCallers ?? [], out _, out string? failure))
        {
            failures.Add($"{HealthOptions.SectionName}:{nameof(HealthOptions.PermittedReadinessCallers)}: {failure}");
        }

        return failures.Count is 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);

        void Require(TimeSpan value, string setting, string purpose)
        {
            if (value <= TimeSpan.Zero)
            {
                failures.Add($"{HealthOptions.SectionName}:{setting} ({value}) must be positive: {purpose}.");
            }
        }
    }
}
