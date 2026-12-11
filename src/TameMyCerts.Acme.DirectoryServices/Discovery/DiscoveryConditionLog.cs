using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>The kinds of lasting condition a discovery refresh finds in the directory.</summary>
internal enum DiscoveryConditionKind
{
    /// <summary>A Certification Authority publishes a Certificate Template the directory does not hold.</summary>
    PublishedTemplateMissing,

    /// <summary>A Certificate Template supersedes a template the directory does not hold.</summary>
    SupersededTemplateMissing,

    /// <summary>
    /// Certificate Templates name each other, directly or round a longer cycle, among the templates
    /// they supersede. Its Certificate Template is every member's name, quoted and in a fixed order.
    /// </summary>
    SupersessionCycle,

    /// <summary>A Certificate Template carries no usable overlap period.</summary>
    OverlapPeriodUnusable,

    /// <summary>
    /// A Certification Authority's own certificate is self-signed: a single-tier PKI, which works and is not
    /// recommended.
    /// </summary>
    IssuingCertificationAuthorityIsRoot,
}

/// <summary>
/// One lasting condition, by what identifies it: the kind, the Certification Authority it is found
/// on (none for one that belongs to the template alone), the Certificate Template it is found on,
/// and the template it names, where the condition names one. A condition that several templates
/// share names them all in the Certificate Template, in a fixed order. A second Certification
/// Authority showing the same problem is a condition of its own.
/// </summary>
internal sealed record DiscoveryCondition(
    DiscoveryConditionKind Kind,
    string? CertificationAuthority,
    string CertificateTemplate,
    string? NamedTemplate = null);

/// <summary>
/// Writes a lasting condition of the directory once when it appears, at Warning, and once when it
/// clears, at Information, and nothing in between: an administrator has to act on these, but a line
/// per refresh for as long as it lasts would bury everything else the Diagnostic Log ships at
/// Warning.
/// </summary>
/// <remarks>
/// The memory is this instance's, held for the process's life, so a restart writes each condition
/// that still holds once more. One instance belongs to one catalog and sees every complete read of
/// the directory in turn; a read that failed is not reported to it, so an outage clears nothing.
/// </remarks>
internal sealed partial class DiscoveryConditionLog(ILogger logger)
{
    private readonly ChangeTracker<DiscoveryCondition> _tracker = new();

    /// <summary>Takes the conditions that hold after a complete read, and writes what appeared and what cleared against the read before.</summary>
    public void Report(IEnumerable<DiscoveryCondition> holding)
    {
        ObservedChange<DiscoveryCondition> change = _tracker.Observe(holding);

        foreach (DiscoveryCondition condition in change.Cleared)
        {
            WriteCleared(condition);
        }

        foreach (DiscoveryCondition condition in change.Appeared)
        {
            WriteAppeared(condition);
        }
    }

    private void WriteAppeared(DiscoveryCondition condition)
    {
        switch (condition.Kind)
        {
            case DiscoveryConditionKind.PublishedTemplateMissing:
                LogPublishedTemplateMissing(logger, condition.CertificationAuthority!, condition.CertificateTemplate);
                break;
            case DiscoveryConditionKind.SupersededTemplateMissing:
                LogSupersededTemplateMissing(logger, condition.CertificateTemplate, condition.NamedTemplate!);
                break;
            case DiscoveryConditionKind.SupersessionCycle:
                LogSupersessionCycle(logger, condition.CertificateTemplate);
                break;
            case DiscoveryConditionKind.IssuingCertificationAuthorityIsRoot:
                LogIssuingCertificationAuthorityIsRoot(logger, condition.CertificationAuthority!);
                break;
            default:
                LogOverlapPeriodUnusable(logger, condition.CertificateTemplate);
                break;
        }
    }

    private void WriteCleared(DiscoveryCondition condition)
    {
        switch (condition.Kind)
        {
            case DiscoveryConditionKind.PublishedTemplateMissing:
                LogPublishedTemplateMissingCleared(logger, condition.CertificationAuthority!, condition.CertificateTemplate);
                break;
            case DiscoveryConditionKind.SupersededTemplateMissing:
                LogSupersededTemplateMissingCleared(logger, condition.CertificateTemplate, condition.NamedTemplate!);
                break;
            case DiscoveryConditionKind.SupersessionCycle:
                LogSupersessionCycleCleared(logger, condition.CertificateTemplate);
                break;
            case DiscoveryConditionKind.IssuingCertificationAuthorityIsRoot:
                LogIssuingCertificationAuthorityIsRootCleared(logger, condition.CertificationAuthority!);
                break;
            default:
                LogOverlapPeriodUnusableCleared(logger, condition.CertificateTemplate);
                break;
        }
    }

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Certification Authority {CertificationAuthority} publishes Certificate Template {CertificateTemplate}, " +
            "but no such template exists in Active Directory. It is skipped. This is written once, when it is first found, " +
            "and again if it returns after it cleared.")]
    private static partial void LogPublishedTemplateMissing(ILogger logger, string certificationAuthority, string certificateTemplate);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Certification Authority {CertificationAuthority} no longer publishes a Certificate Template " +
            "{CertificateTemplate} that is missing from Active Directory: the template exists now, or is no longer published.")]
    private static partial void LogPublishedTemplateMissingCleared(ILogger logger, string certificationAuthority, string certificateTemplate);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Certificate Template {CertificateTemplate} names {SupersededTemplate} among the Certificate Templates it " +
            "supersedes, but no such template exists in Active Directory: it was deleted, or its name is misspelled. " +
            "It is passed over; edit the Superseded Templates list if the name is wrong. " +
            "This is written once, when it is first found, and again if it returns after it cleared.")]
    private static partial void LogSupersededTemplateMissing(ILogger logger, string certificateTemplate, string supersededTemplate);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Certificate Template {CertificateTemplate} no longer names a missing {SupersededTemplate} among the " +
            "Certificate Templates it supersedes: the template exists now, or is no longer named.")]
    private static partial void LogSupersededTemplateMissingCleared(ILogger logger, string certificateTemplate, string supersededTemplate);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Certificate Templates {CertificateTemplates} name each other among the Certificate Templates they " +
            "supersede. For a client that names no profile, each of them drops the ones it names from a request it " +
            "serves itself, as any successor does. When the request would then land on none of them, but on another " +
            "Certificate Template, a tie or a refusal, they all stay and the request is decided as though none named " +
            "another: the one the extended key usages favour is chosen, or the request is refused as ambiguous. Which " +
            "requests go to which of them may not be what you meant. Remove the template that " +
            "is meant to stay from the Superseded Templates tab of every template that names it. " +
            "This is written once, when it is first found, and again if it returns after it cleared.")]
    private static partial void LogSupersessionCycle(ILogger logger, string certificateTemplates);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Certificate Templates {CertificateTemplates} no longer name each other among the Certificate Templates " +
            "they supersede, or are no longer discovered.")]
    private static partial void LogSupersessionCycleCleared(ILogger logger, string certificateTemplates);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Certificate Template {CertificateTemplate} carries no usable pKIOverlapPeriod. " +
            "Renewal information for its certificates will open the window six hours before expiry. " +
            "This is written once, when it is first found, and again if it returns after it cleared.")]
    private static partial void LogOverlapPeriodUnusable(ILogger logger, string certificateTemplate);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Certificate Template {CertificateTemplate} now carries a usable pKIOverlapPeriod, or is no longer discovered.")]
    private static partial void LogOverlapPeriodUnusableCleared(ILogger logger, string certificateTemplate);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Certification Authority {CertificationAuthority} has a self-signed certificate: it is a root issuing " +
            "directly, a single-tier PKI, which is supported, but discouraged. It serves, and delivers the root with " +
            "each certificate, but the root's private key is online and the Certification Authority cannot be revoked " +
            "without every relying party replacing the root it trusts. Issue from a subordinate Certification " +
            "Authority under an offline root instead. This is written once, when it is " +
            "first found, and again if it returns after it cleared.")]
    private static partial void LogIssuingCertificationAuthorityIsRoot(ILogger logger, string certificationAuthority);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Certification Authority {CertificationAuthority} no longer has a self-signed certificate, or is no longer discovered.")]
    private static partial void LogIssuingCertificationAuthorityIsRootCleared(ILogger logger, string certificationAuthority);
}
