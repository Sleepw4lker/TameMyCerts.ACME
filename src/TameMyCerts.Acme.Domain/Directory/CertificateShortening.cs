namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// Whether a Certification Authority's own expiry shortens the certificates of a Servable
/// Certificate Template (ADR 0012): what the Readiness Report warns of and Admin Event 6010 says.
/// </summary>
public static class CertificateShortening
{
    /// <summary>
    /// The Certification Authority's own certificate expires sooner than the template's validity
    /// period plus its Renewal Period from <paramref name="now"/>, and the template is Servable
    /// there. AD CS issues nothing past its own expiry, so certificates from the template come out
    /// shorter than it says, and soon shorter than its Renewal Period.
    /// </summary>
    public static bool Shortens(JudgedPublishedTemplate published, DateTime now) =>
        published.CertificationAuthority.CertificateNotAfterUtc is DateTime expiresAt
        && published.Template.ValidityPeriod is TimeSpan validity
        && expiresAt < now + validity + published.Template.RenewalPeriod
        && published.IsServable;
}
