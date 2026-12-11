namespace TameMyCerts.Acme.CertificationAuthority.Interop;

/// <summary>
/// The COM seam onto ADCS: each call is one COM call, and every object handed out is bound to
/// exactly one Certification Authority.
/// </summary>
/// <remarks>
/// <para>
/// This is the boundary ADR 0010 draws. The adapter behind it contains no logic and is excluded
/// from coverage; everything that decides anything — which configuration entry is the one asked
/// for, what a disposition code means, what a PKCS#7 blob holds — lives above it in
/// <see cref="CertificationAuthorityClient"/>, which is covered against a fake of this seam.
/// </para>
/// <para>
/// A request or administration object is opened for one operation against one configuration
/// string and released afterwards. Both COM classes cache the connection they made for the first
/// configuration string they were used with, so an object reused across Certification Authorities
/// would talk to the wrong one; and a cached connection to a Certification Authority that has
/// restarted stays broken, so an object kept across operations would need eviction logic the
/// adapter is not allowed to have.
/// </para>
/// </remarks>
public interface ICertificationAuthorityInterop
{
    /// <summary>The Certification Authorities ADCS enumerates for this forest, as <c>ICertConfig</c> lists them.</summary>
    IReadOnlyList<CertificationAuthorityConfiguration> ReadConfigurations();

    /// <summary>A fresh enrollment object bound to one Certification Authority.</summary>
    ICertificateRequestInterop OpenRequest(string configurationString);

    /// <summary>A fresh administration object bound to one Certification Authority.</summary>
    ICertificateAdministrationInterop OpenAdministration(string configurationString);

    /// <summary>
    /// Creates and releases an administration object without connecting to anything, which is
    /// how the presence of the administration library is proved: it is part of Windows Server and
    /// absent on a Windows client.
    /// </summary>
    void LoadAdministrationLibrary();
}
