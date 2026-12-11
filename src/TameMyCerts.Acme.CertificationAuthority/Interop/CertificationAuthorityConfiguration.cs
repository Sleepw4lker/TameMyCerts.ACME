namespace TameMyCerts.Acme.CertificationAuthority.Interop;

/// <summary>
/// One entry of the configuration set ADCS enumerates.
/// </summary>
/// <param name="SanitizedName">
/// The CA's sanitized name: its common name with every character a directory name cannot hold
/// written as <c>!xxxx</c>. It identifies the Certification Authority, so two entries of one
/// sanitized name are one Certification Authority at two addresses.
/// </param>
/// <param name="ConfigurationString">The <c>host\CA name</c> form every ADCS call addresses the CA by.</param>
public sealed record CertificationAuthorityConfiguration(
    string SanitizedName,
    string ConfigurationString)
{
    /// <summary>
    /// The CA's sanitized short name: the sanitized name, truncated and given a hash when it is
    /// longer than the 64 characters a <c>cn</c> holds. The <c>cn</c> of the CA's
    /// <c>pKIEnrollmentService</c> object, which is the name discovery knows a Certification
    /// Authority by, is this or the sanitized name, so a lookup accepts either. The same as
    /// <see cref="SanitizedName"/> unless set.
    /// </summary>
    public string SanitizedShortName { get; init; } = SanitizedName;
}
