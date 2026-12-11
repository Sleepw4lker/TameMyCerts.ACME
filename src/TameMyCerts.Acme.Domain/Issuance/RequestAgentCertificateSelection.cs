namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// Picks the Request Agent Certificate that signs submissions for a Certificate Template, out of
/// everything the host holds.
/// </summary>
/// <remarks>
/// <para>
/// Nothing here validates a chain, a trust path or an issuer. The Certification Authority decides
/// whether it accepts a signer, and it is the only party that can: the rules it applies are not
/// stated by the protocol, so a second opinion formed here could only refuse a certificate the CA
/// would have taken. In particular a Request Agent Certificate need not be issued by the
/// Certification Authority being submitted to (ADR 0042).
/// </para>
/// <para>
/// What is checked is what the Certificate Template states and the Certification Authority must
/// enforce on it: the application policies and the issuance policies a signing certificate has to
/// carry (ADR 0042). A certificate the CA must reject is never selected, so the template is refused
/// when an Order is placed instead of failing at finalize.
/// </para>
/// <para>
/// The order is total and deterministic, because two nodes of one deployment read the same store
/// and must reach the same answer.
/// </para>
/// </remarks>
public static class RequestAgentCertificateSelection
{
    /// <summary>
    /// <c>szOID_ENROLLMENT_AGENT</c>, the Certificate Request Agent extended key usage: what makes
    /// a certificate a Request Agent Certificate.
    /// </summary>
    public const string CertificateRequestAgentPolicy = "1.3.6.1.4.1.311.20.2.1";

    /// <summary>
    /// The certificate that signs for a template demanding these application and issuance
    /// policies, the newer candidate held back by an unreadable private key, and whether the
    /// issuance policies alone left nothing to sign with.
    /// </summary>
    /// <param name="candidates">Everything the store holds, in any order.</param>
    /// <param name="requiredApplicationPolicies">
    /// The application policies the Certificate Template demands of a signature. Certificate
    /// Request Agent is required on top of these, and a template that names none still gets it:
    /// a search with no policy criterion at all would select the host's own TLS certificate.
    /// </param>
    /// <param name="requiredIssuancePolicies">
    /// The issuance policies the Certificate Template demands of a signature
    /// (<c>msPKI-RA-Policies</c>): each must be in the candidate's certificate policies extension,
    /// as the Certification Authority requires of a signing certificate (MS-WCCE
    /// 3.2.2.6.2.1.4.5.3). Empty for a template that demands none, which is most of them.
    /// </param>
    /// <param name="now">The moment validity is judged at.</param>
    public static RequestAgentCertificateChoice Choose(
        IReadOnlyList<RequestAgentCertificate> candidates,
        IReadOnlySet<string> requiredApplicationPolicies,
        IReadOnlySet<string> requiredIssuancePolicies,
        DateTime now)
    {
        List<RequestAgentCertificate> eligibleButForIssuancePolicies =
        [
            .. Ranked(candidates.Where(candidate => IsEligible(candidate, requiredApplicationPolicies, now))),
        ];

        // Each demanded identifier must be there as it stands. anyPolicy (2.5.29.32.0) in a
        // certificate is not taken to stand for a specific policy: whether the Certification
        // Authority accepts it in place of one is not stated by the protocol and has not been
        // seen, so it would be a guess that turns into a rejection at finalize.
        List<RequestAgentCertificate> eligible =
        [
            .. eligibleButForIssuancePolicies
                .Where(candidate => requiredIssuancePolicies.All(candidate.IssuancePolicies.Contains)),
        ];

        RequestAgentCertificate? selected = eligible.FirstOrDefault(candidate => candidate.PrivateKeyAccessible);

        // Everything ahead of the selected certificate in the same order was held back for the one
        // reason eligibility does not cover, so the first of them is the newest one lost that way.
        RequestAgentCertificate? newerWithUnreadableKey = eligible
            .TakeWhile(candidate => !ReferenceEquals(candidate, selected))
            .FirstOrDefault();

        // No certificate carries the issuance policies, yet one would have signed without them:
        // that is the reason to name, rather than "no Request Agent Certificate" when one is
        // plainly there. A certificate that carries them but whose key cannot be opened is the
        // other reason, and is left to be named as that.
        bool issuancePoliciesUnmet = eligible.Count is 0
            && eligibleButForIssuancePolicies.Any(candidate => candidate.PrivateKeyAccessible);

        return new RequestAgentCertificateChoice(selected, newerWithUnreadableKey, issuancePoliciesUnmet);
    }

    /// <summary>
    /// The certificates in the order selection ranks them: the latest NotBefore first, then the
    /// latest NotAfter, then by thumbprint, so that the order is total and every node reaches the
    /// same one.
    /// </summary>
    /// <param name="certificates">The certificates, in any order.</param>
    public static IEnumerable<RequestAgentCertificate> Ranked(IEnumerable<RequestAgentCertificate> certificates) =>
        certificates
            .OrderByDescending(certificate => certificate.NotBefore)
            .ThenByDescending(certificate => certificate.NotAfter)
            .ThenBy(certificate => certificate.Thumbprint, StringComparer.Ordinal);

    private static bool IsEligible(
        RequestAgentCertificate candidate,
        IReadOnlySet<string> requiredApplicationPolicies,
        DateTime now)
    {
        if (!candidate.PermitsDigitalSignature)
        {
            return false;
        }

        if (now < candidate.NotBefore || now > candidate.NotAfter)
        {
            return false;
        }

        if (!candidate.ApplicationPolicies.Contains(CertificateRequestAgentPolicy))
        {
            return false;
        }

        return requiredApplicationPolicies.All(candidate.ApplicationPolicies.Contains);
    }
}
