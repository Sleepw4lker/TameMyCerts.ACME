using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// Reads the issuance policies a certificate carries: the policy identifiers of its certificate
/// policies extension (RFC 5280 §4.2.1.4).
/// </summary>
/// <remarks>
/// This is what a Certificate Template's <c>msPKI-RA-Policies</c> is matched against when a
/// Request Agent Certificate is chosen. The platform has no decoder for the extension, so it is read
/// here, above the store adapter, where it is held to the coverage floor (ADR 0010).
/// </remarks>
public static class CertificatePolicies
{
    /// <summary><c>id-ce-certificatePolicies</c>.</summary>
    public const string ExtensionOid = "2.5.29.32";

    /// <summary>
    /// <c>anyPolicy</c>: what the console calls All Issuance Policies. Read like any other
    /// identifier, and never taken to stand for a specific policy (ADR 0042).
    /// </summary>
    public const string AnyPolicy = "2.5.29.32.0";

    /// <summary>
    /// The policy identifiers of every certificate policies extension among these. A certificate
    /// with no such extension carries none, and so does one whose extension cannot be read: a
    /// policy that cannot be seen is not one a signature can be relied on to carry.
    /// </summary>
    /// <param name="extensions">The certificate's extensions, as the platform decoded them.</param>
    /// <returns>The identifiers in dotted form; empty when there are none.</returns>
    public static IReadOnlySet<string> Read(IEnumerable<X509Extension> extensions) =>
        // certificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation
        // PolicyInformation ::= SEQUENCE { policyIdentifier, policyQualifiers OPTIONAL }
        // The qualifiers say where a policy is described, not which it is, so they are not read.
        ExtensionOids.ReadSequenceOf(extensions, ExtensionOid, policyInformations => policyInformations.ReadSequence().ReadObjectIdentifier())
            ?? new HashSet<string>(StringComparer.Ordinal);
}
