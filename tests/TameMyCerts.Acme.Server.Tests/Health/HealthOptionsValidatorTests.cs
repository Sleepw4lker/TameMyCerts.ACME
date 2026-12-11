using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Health;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>
/// A health threshold nothing could be judged against fails at startup, naming the setting and
/// what it is for, so that an administrator reading the refusal knows what to put there.
/// </summary>
public sealed class HealthOptionsValidatorTests
{
    private static ValidateOptionsResult Validate(HealthOptions options) =>
        new HealthOptionsValidator().Validate(null, options);

    [Fact]
    public void The_defaults_are_accepted()
    {
        Assert.True(Validate(new HealthOptions()).Succeeded);
    }

    [Fact]
    public void Each_threshold_that_is_not_positive_is_refused_with_what_it_is_for()
    {
        ValidateOptionsResult result = Validate(new HealthOptions
        {
            DiscoveryStalenessThreshold = TimeSpan.Zero,
            AuditChannelMinimumRetention = TimeSpan.Zero,
            CertificationAuthorityProbeInterval = TimeSpan.Zero,
            RequestAgentCertificateExpiryWarning = TimeSpan.FromDays(-1),
        });

        Assert.Equal(
            [
                "Acme:Health:DiscoveryStalenessThreshold (00:00:00) must be positive: how old the last known good view "
                    + "of Active Directory may be before readiness calls discovery stale.",
                "Acme:Health:AuditChannelMinimumRetention (00:00:00) must be positive: how far back the audit channel "
                    + "is expected to reach before the Readiness Report reports Wrap Pressure.",
                "Acme:Health:CertificationAuthorityProbeInterval (00:00:00) must be positive: how often each "
                    + "Certification Authority is reached with the connect-only probe.",
                "Acme:Health:RequestAgentCertificateExpiryWarning (-1.00:00:00) must be positive: how long before a "
                    + "Request Agent Certificate expires readiness starts reporting it.",
            ],
            result.Failures);
    }

    [Fact]
    public void A_Request_Agent_Certificate_expiry_warning_of_zero_is_refused_on_its_own()
    {
        ValidateOptionsResult result = Validate(new HealthOptions { RequestAgentCertificateExpiryWarning = TimeSpan.Zero });

        Assert.True(result.Failed);
        Assert.StartsWith("Acme:Health:RequestAgentCertificateExpiryWarning (00:00:00)", Assert.Single(result.Failures));
    }
}
