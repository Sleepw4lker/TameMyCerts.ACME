namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// A name AD CS enumerates more than one Certification Authority under, as a sanitized name or a
/// sanitized short name, which ADCS should never produce: none of them is addressed by it, lest one
/// be sent another's requests.
/// </summary>
/// <param name="Name">The name they share.</param>
/// <param name="CertificationAuthorities">The Certification Authorities that go by it, by sanitized name, in the order AD CS listed them.</param>
public sealed record CertificationAuthorityNameCollision(string Name, IReadOnlyList<string> CertificationAuthorities);
