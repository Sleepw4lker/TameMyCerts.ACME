using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Server.Retention;

/// <summary>
/// The two retention periods that are configured rather than derived (ADR 0021): how long an
/// Account may go without its key signing anything before the sweep deletes it, and how long an
/// issued certificate's chain is cached.
/// </summary>
/// <remarks>
/// Every other period follows from what the row is for. The dormancy period is a policy
/// judgement: data protection may push it shorter, audit requirements longer. The chain cache is
/// database headroom against load on the Certification Authority, which differs per deployment.
/// </remarks>
public sealed class RetentionOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Acme:Retention";

    /// <summary>
    /// How long an Account that holds no Issuance Record and no Order may go without its key
    /// signing a request that verifies, before it is a Dormant Account and is deleted. Two years.
    /// There is no setting for never: a deployment that wants that sets a very large value.
    /// </summary>
    public TimeSpan AccountDormancy { get; set; } = TimeSpan.FromDays(730);

    /// <summary>
    /// How long the chain of a certificate is kept after issuance, before the certificate resource
    /// is answered by fetching it back from the Certification Authority (ADR 0022). The Order's
    /// lifetime by default; between 7 and 30 days. It applies to certificates issued after a
    /// change: each Issuance Record stores its own due time.
    /// </summary>
    public TimeSpan CertificateChainCache { get; set; } = Order.Lifetime;
}
