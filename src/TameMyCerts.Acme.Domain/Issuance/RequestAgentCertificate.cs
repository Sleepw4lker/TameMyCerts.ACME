namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// One Request Agent Certificate the ACME Server's host holds, described by the facts that decide
/// whether it can sign a submission.
/// </summary>
/// <remarks>
/// This is a description, not a handle: the certificate itself and its private key never leave the
/// store adapter. Everything above the port decides with these facts and names the certificate by
/// its thumbprint.
/// </remarks>
/// <param name="Thumbprint">
/// The thumbprint as the certificate stores and consoles print it — uppercase hex, no spaces —
/// so that what an Audit Event or the readiness report names is what `certlm.msc` shows.
/// </param>
/// <param name="NotBefore">The start of the validity period, in UTC.</param>
/// <param name="NotAfter">The end of the validity period, in UTC.</param>
/// <param name="ApplicationPolicies">
/// The object identifiers of the certificate's extended key usages. A certificate with no extended
/// key usage extension is good for anything, but is deliberately treated as holding none: a
/// Request Agent Certificate that does not say it is one is not selected.
/// </param>
/// <param name="IssuancePolicies">
/// The object identifiers of the certificate's certificate policies extension: the issuance
/// policies it was issued under, which a Certificate Template can demand of a signature on top of
/// application policies. Empty when the certificate carries no such extension, or one that cannot be
/// read. The policy qualifiers are not kept: a Certification Authority matches identifiers only.
/// </param>
/// <param name="PermitsDigitalSignature">
/// Whether the key usage extension permits <c>digitalSignature</c>, which signing a submission is.
/// True when the certificate carries no key usage extension at all, which constrains nothing.
/// </param>
/// <param name="PrivateKeyAccessible">
/// Whether the identity the ACME Server runs as can open the private key. False is routine rather
/// than exceptional: an autoenrolled renewal rebuilds a key's permissions from the Certificate
/// Template, so a newly renewed certificate can arrive with a key this identity cannot use.
/// </param>
public sealed record RequestAgentCertificate(
    string Thumbprint,
    DateTime NotBefore,
    DateTime NotAfter,
    IReadOnlySet<string> ApplicationPolicies,
    IReadOnlySet<string> IssuancePolicies,
    bool PermitsDigitalSignature,
    bool PrivateKeyAccessible);
