using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.CertificationAuthority;

/// <summary>
/// The local machine's personal certificate store, read for Request Agent Certificates and used to
/// sign a submission with one.
/// </summary>
/// <remarks>
/// <para>
/// This adapter judges nothing. It reports what each certificate says about itself — its validity,
/// its extended key usages, its issuance policies, its key usage, and whether its private key
/// opens — and <see cref="RequestAgentCertificateSelection"/> decides from that. A certificate whose private
/// key cannot be opened is reported as such rather than skipped, because that is the shape an
/// autoenrolled renewal takes and the readiness report says so out loud.
/// </para>
/// <para>
/// The private key is used in place and never exported. Signing drives whatever provider holds the
/// key — a legacy cryptographic service provider or a key storage provider alike — through the
/// platform's own PKCS#7 implementation.
/// </para>
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public sealed class WindowsRequestAgentCertificateStore : IRequestAgentCertificateStore
{
    /// <summary><c>id-data</c>: what a PKCS#7 carrying a certificate request encapsulates it as.</summary>
    private static readonly Oid s_dataContentType = new("1.2.840.113549.1.7.1");

    /// <inheritdoc/>
    public IReadOnlyList<RequestAgentCertificate> ReadCandidates()
    {
        using X509Store store = new(StoreName.My, StoreLocation.LocalMachine);

        try
        {
            store.Open(OpenFlags.ReadOnly);
        }
        catch (CryptographicException exception)
        {
            throw new InvalidOperationException(
                "The local machine's personal certificate store could not be opened, so no Request Agent " +
                "Certificate could be found. Certificate Templates that require an authorized signature " +
                "cannot be served until it can be read.",
                exception);
        }

        List<RequestAgentCertificate> candidates = [];

        foreach (X509Certificate2 certificate in store.Certificates)
        {
            using (certificate)
            {
                candidates.Add(Describe(certificate));
            }
        }

        return candidates;
    }

    /// <inheritdoc/>
    public byte[] SignRequest(string thumbprint, byte[] certificateSigningRequestDer)
    {
        using X509Store store = new(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);

        X509Certificate2Collection found =
            store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);

        try
        {
            X509Certificate2 certificate = found.Count > 0
                ? found[0]
                : throw new InvalidOperationException(
                    $"No certificate with thumbprint '{thumbprint}' is in the local machine's personal " +
                    "certificate store any more. It was there when Active Directory was last read; a " +
                    "replacement will be picked up at the next discovery refresh.");

            SignedCms signedData = new(new ContentInfo(s_dataContentType, certificateSigningRequestDer), detached: false);

            try
            {
                signedData.ComputeSignature(new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, certificate)
                {
                    IncludeOption = X509IncludeOption.EndCertOnly,
                });
            }
            catch (CryptographicException exception)
            {
                throw new InvalidOperationException(
                    $"The private key of the Request Agent Certificate with thumbprint '{thumbprint}' could not " +
                    "be used to sign the request. Check that the identity this ACME Server runs as holds Read on " +
                    "that certificate's private key.",
                    exception);
            }

            return signedData.Encode();
        }
        finally
        {
            foreach (X509Certificate2 certificate in found)
            {
                certificate.Dispose();
            }
        }
    }

    /// <summary>What one certificate in the store says about itself.</summary>
    private static RequestAgentCertificate Describe(X509Certificate2 certificate) =>
        new(
            certificate.Thumbprint,
            certificate.NotBefore.ToUniversalTime(),
            certificate.NotAfter.ToUniversalTime(),
            ExtendedKeyUsages.CarriedBy(certificate.Extensions),
            CertificatePolicies.Read(certificate.Extensions),
            PermitsDigitalSignature(certificate),
            PrivateKeyOpens(certificate));

    /// <summary>
    /// Whether the key usage extension permits signing. A certificate carrying no key usage
    /// extension constrains nothing, so it permits it.
    /// </summary>
    private static bool PermitsDigitalSignature(X509Certificate2 certificate)
    {
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension is X509KeyUsageExtension keyUsage)
            {
                return keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature);
            }
        }

        return true;
    }

    /// <summary>
    /// Whether the private key can actually be opened by the identity this process runs as, which
    /// is not the same question as whether the certificate has one: the key's own permissions
    /// decide, and an autoenrolled renewal rebuilds them from the Certificate Template.
    /// </summary>
    private static bool PrivateKeyOpens(X509Certificate2 certificate)
    {
        if (!certificate.HasPrivateKey)
        {
            return false;
        }

        try
        {
            using AsymmetricAlgorithm? key =
                certificate.GetRSAPrivateKey() ?? (AsymmetricAlgorithm?)certificate.GetECDsaPrivateKey();

            return key is not null;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
