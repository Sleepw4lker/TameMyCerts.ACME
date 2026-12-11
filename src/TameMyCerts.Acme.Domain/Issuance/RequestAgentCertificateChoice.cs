namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// Which Request Agent Certificate signs for a Certificate Template, and what is worth reporting
/// about the ones that did not.
/// </summary>
/// <param name="Selected">
/// The certificate that signs, or null when the host holds none that can. Null is a servability
/// defect for a Certificate Template that demands a signature, and nothing at all for one that
/// does not.
/// </param>
/// <param name="NewerWithUnreadableKey">
/// A certificate that would have been selected ahead of <paramref name="Selected"/> but whose
/// private key could not be opened, or null when there is none. This is what an autoenrolled
/// renewal looks like from here: the new certificate is in the store, its key permissions were
/// rebuilt from the Certificate Template, and the identity the ACME Server runs as was left out.
/// Issuance carries on with the older certificate, so nothing breaks until that one expires —
/// which is exactly why it is reported rather than passed over.
/// </param>
/// <param name="IssuancePoliciesUnmet">
/// Whether nothing was selected only because of the issuance policies the Certificate Template
/// demands: the host holds a certificate that would otherwise have signed, but it does not carry
/// every one of them. Always false when a certificate was selected.
/// </param>
public sealed record RequestAgentCertificateChoice(
    RequestAgentCertificate? Selected,
    RequestAgentCertificate? NewerWithUnreadableKey,
    bool IssuancePoliciesUnmet)
{
    /// <summary>Nothing eligible in the store, and nothing worth reporting about it.</summary>
    public static readonly RequestAgentCertificateChoice None = new(null, null, IssuancePoliciesUnmet: false);

    /// <summary>
    /// Whether the certificate that signs expires within <paramref name="warning"/> of
    /// <paramref name="now"/>, or has expired: the window in which an administrator is warned. False
    /// when none signs. Asked by each reader at its own time and with the setting in force then,
    /// since a choice lives as long as the view that made it.
    /// </summary>
    public bool IsExpiringWithin(DateTime now, TimeSpan warning) =>
        Selected is RequestAgentCertificate selected && selected.NotAfter - now <= warning;
}
