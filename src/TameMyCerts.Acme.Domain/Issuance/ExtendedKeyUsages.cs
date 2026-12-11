using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// Reads the extended key usages a CSR asks for or a certificate carries: the key purpose
/// identifiers of its extended key usage extension (RFC 5280 §4.2.1.12).
/// </summary>
/// <remarks>
/// The extension's bytes arrive undecoded, from a CSR (the client's to get wrong) or from a
/// certificate in the local machine's store (anyone's who could put one there), and the platform's
/// decoder throws on the first malformed one. They are read here instead, above the store adapter,
/// where it is held to the coverage floor (ADR 0010), and what cannot be read is reported rather
/// than thrown: a CSR is then refused, and a certificate carries none.
/// </remarks>
public static class ExtendedKeyUsages
{
    /// <summary><c>id-ce-extKeyUsage</c>.</summary>
    public const string ExtensionOid = "2.5.29.37";

    /// <summary>
    /// The key purpose identifiers of every extended key usage extension among these, or null when
    /// one of them cannot be read. With no such extension there are none.
    /// </summary>
    /// <param name="extensions">The extensions, as the platform loaded them.</param>
    /// <returns>The identifiers in dotted form; empty when there are none; null when an extension is not valid DER.</returns>
    public static IReadOnlySet<string>? Read(IEnumerable<X509Extension> extensions) =>
        // ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId
        // KeyPurposeId ::= OBJECT IDENTIFIER
        ExtensionOids.ReadSequenceOf(extensions, ExtensionOid, keyPurposes => keyPurposes.ReadObjectIdentifier());

    /// <summary>
    /// The extended key usages a certificate carries, as a Request Agent Certificate is judged by
    /// them. A certificate with no such extension is good for every purpose, and is reported as
    /// carrying none: a Request Agent Certificate that does not say it is one is not one as far as
    /// selection is concerned. Nor is one whose extension cannot be read, and reading it so keeps
    /// one malformed certificate from hiding every other candidate in the store.
    /// </summary>
    /// <param name="extensions">The certificate's extensions, as the platform decoded them.</param>
    /// <returns>The identifiers in dotted form; empty when there are none or they cannot be read.</returns>
    public static IReadOnlySet<string> CarriedBy(IEnumerable<X509Extension> extensions) =>
        Read(extensions) ?? new HashSet<string>(StringComparer.Ordinal);
}
