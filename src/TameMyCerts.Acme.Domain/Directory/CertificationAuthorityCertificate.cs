using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// What the Certification Authority's own certificate says about where it sits in the PKI: whether
/// it is a root, which makes the deployment single-tier, which is supported, but discouraged (ADR 0078), and when it
/// expires, which caps the lifetime of every certificate it issues (ADR 0012).
/// </summary>
public static class CertificationAuthorityCertificate
{
    /// <summary>
    /// Whether the current certificate among the Certification Authority's own is self-signed: its
    /// subject equals its issuer, and its signature verifies with its own key. The name alone is not
    /// enough, since a renewal of a subordinate CA under the same name is not a root.
    /// </summary>
    /// <param name="certificates">
    /// The DER encoding of every certificate the directory holds for the Certification Authority.
    /// With several (renewals), the one that became valid last is judged.
    /// </param>
    /// <returns>
    /// False when there is none, or when the current one cannot be read: a certificate that cannot be
    /// judged is not reported as a root, since the warning must not be raised on a guess.
    /// </returns>
    public static bool IsSelfSigned(IReadOnlyList<byte[]> certificates) =>
        JudgeCurrent(certificates, IsSelfSigned, false);

    /// <summary>
    /// When the current certificate among the Certification Authority's own expires: the date AD CS
    /// truncates every certificate it issues to, whatever the template's validity (ADR 0012). Read
    /// from what discovery already holds, the <c>cACertificate</c> attribute of the
    /// <c>pKIEnrollmentService</c> object, so that knowing it costs no call to the Certification
    /// Authority and no permission on it.
    /// </summary>
    /// <param name="certificates">
    /// The DER encoding of every certificate the directory holds for the Certification Authority.
    /// With several (renewals), the one that became valid last is the one it issues under.
    /// </param>
    /// <returns>Null when there is none, or when the current one cannot be read.</returns>
    public static DateTime? ExpiryOf(IReadOnlyList<byte[]> certificates) =>
        JudgeCurrent<DateTime?>(certificates, certificate => certificate.NotAfter.ToUniversalTime(), null);

    private static T JudgeCurrent<T>(IReadOnlyList<byte[]> certificates, Func<X509Certificate2, T> judge, T unjudged)
    {
        List<X509Certificate2> loaded = [];

        try
        {
            foreach (byte[] encoded in certificates)
            {
                loaded.Add(DerCertificate.Load(encoded));
            }

            X509Certificate2? current = loaded.OrderByDescending(certificate => certificate.NotBefore).FirstOrDefault();

            return current is null ? unjudged : judge(current);
        }
        // Stryker disable once Block: without the block the method returns its type's default, which is what both callers pass as unjudged
        catch (CryptographicException)
        {
            return unjudged;
        }
        finally
        // Stryker disable once Block: disposing frees native memory early and changes no answer, and the finally block does nothing else
        {
            // Stryker disable once Block: disposing frees native memory early and changes no answer
            foreach (X509Certificate2 certificate in loaded)
            {
                // Stryker disable once Statement: disposing frees native memory early and changes no answer
                certificate.Dispose();
            }
        }
    }

    /// <summary>
    /// Whether the certificate is self-signed: its subject equals its issuer, and its signature
    /// verifies with its own key. A self-issued certificate signed by another key, such as the one
    /// that links a renewed root's new key to its old one, is not. What makes a Certification
    /// Authority a root here, and what decides whether a root is delivered in a chain (ADR 0078).
    /// </summary>
    public static bool IsSelfSigned(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        if (!certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData))
        {
            return false;
        }

        // The certificate is its own and only trust anchor, so building the chain makes the platform
        // verify the signature against the certificate's own key. Expiry and revocation are not
        // what is asked: an expired root is still a root.
        using X509Chain chain = new();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        // Stryker disable once Statement: the platform verifies a self-issued certificate's signature with its own key either way
        chain.ChainPolicy.CustomTrustStore.Add(certificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.Build(certificate);

        // A certificate another key signed names that key in its authority key identifier, and the
        // platform then looks for that issuer and reports a partial chain instead of an invalid
        // signature: the link an AD CS root renewal with a new key leaves is self-issued, never
        // self-signed (#1711).
        const X509ChainStatusFlags notItsOwn = X509ChainStatusFlags.NotSignatureValid | X509ChainStatusFlags.PartialChain;
        foreach (X509ChainStatus status in chain.ChainStatus)
        {
            if ((status.Status & notItsOwn) is not 0)
            {
                return false;
            }
        }

        return true;
    }
}
