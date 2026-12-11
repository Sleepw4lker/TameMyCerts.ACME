using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Domain.Tests.Issuance;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// Seeded mutations of an issued certificate, as a client presents one for revocation (RFC 8555
/// §7.6): of its bytes as sent, and of its TBSCertificate signed again, which gets a mutation into
/// the extensions with a signature that still verifies. Loading never throws anything but the
/// refusal, a certificate it loads is exactly the bytes handed over, and what the revocation path
/// reads from it afterwards (its thumbprint, its issuer's key identifier, its names) throws nothing
/// and names only what the platform reads in it too, and the common name verification lets through
/// only a subject the CSR's judge would let through.
/// </summary>
public sealed class DerCertificateMutationTests
{
    [Fact]
    public void A_mutated_certificate_throws_nothing_but_the_refusal_and_loads_only_as_exactly_its_bytes()
    {
        using var key = RSA.Create(WeakRsaKeys.FermatResistantNeighbours());
        byte[] sample = IssuedCertificateSample(key);
        byte[] tbs = ResignedCertificate.TbsOf(sample);
        MutationFindings findings = new();
        int loaded = 0;

        IEnumerable<Mutation> mutations = Mutator.Bytes(sample, 111901, 300)
            .Concat(Mutator.Truncations(sample, 24))
            .Concat(Mutator.DerLengths(sample, 111902, 200))
            .Concat(Mutator.Bytes(tbs, 111903, 300).Select(inner => ResignedCertificate.Of(inner, tbs, key)))
            .Concat(Mutator.DerLengths(tbs, 111904, 200).Select(inner => ResignedCertificate.Of(inner, tbs, key)))
            .Concat(CertificateExtensionEdits.Structural(tbs).Select(inner => ResignedCertificate.Of(inner, tbs, key)));

        foreach (Mutation mutation in mutations)
        {
            byte[] mutated = mutation.Apply(sample);

            findings.Check(mutation, mutated, () =>
            {
                string? violation = LoadAndJudge(mutated, out bool wasLoaded);

                if (wasLoaded)
                {
                    loaded++;
                }

                return violation;
            });
        }

        findings.AssertNone(minimum: 1080);

        // Re-signed mutations that leave the structure alone, of the serial number say, load: the
        // run reached what is read after loading, not only the refusals.
        Assert.InRange(loaded, 100, findings.Checked);
    }

    /// <summary>Loads the bytes as the ACME Server does; what is wrong with what follows, or null when nothing is or they are refused.</summary>
    internal static string? LoadAndJudge(byte[] mutated, out bool loaded)
    {
        X509Certificate2 certificate;
        loaded = false;

        try
        {
            certificate = DerCertificate.Load(mutated);
        }
        catch (CryptographicException)
        {
            return null;
        }

        loaded = true;

        using (certificate)
        {
            return Judge(certificate, mutated);
        }
    }

    /// <summary>What is wrong with a certificate that loaded, or null when nothing is.</summary>
    private static string? Judge(X509Certificate2 certificate, byte[] mutated)
    {
        if (!certificate.RawData.AsSpan().SequenceEqual(mutated))
        {
            return "loaded a certificate whose bytes are not exactly the ones handed over";
        }

        if (IssuedCertificate.ThumbprintOf(certificate) != Convert.ToHexString(SHA256.HashData(mutated)))
        {
            return "took the thumbprint of other bytes than the ones handed over";
        }

        _ = IssuedCertificate.IssuerKeyIdentifierOf(certificate);

        if (SubjectAlternativeNames.TryRead(certificate.Extensions, out IReadOnlySet<Identifier> identifiers) is not null)
        {
            return null;
        }

        HashSet<string> expected = new(StringComparer.Ordinal);

        foreach (X509Extension extension in certificate.Extensions.Where(extension => extension.Oid?.Value is "2.5.29.17"))
        {
            if (ReferenceNames.OfExtension(extension.RawData) is not IReadOnlySet<string> names)
            {
                return "read names from a subject alternative name extension that the platform cannot decode";
            }

            expected.UnionWith(names);
        }

        HashSet<string> read = [.. identifiers.Select(Name)];

        if (!read.SetEquals(expected))
        {
            return $"read the names {string.Join(", ", read.Order())} where the platform reads {string.Join(", ", expected.Order())}";
        }

        // Verification holds the issued certificate's common name to the CSR's rule: what it lets
        // through, the CSR's judge would let through too, and reading the subject throws nothing.
        return CommonNames.Check(certificate.SubjectName, identifiers, out _) is CommonNameFault.None
            ? CertificateSigningRequestMutationTests.SubjectFault(certificate.SubjectName, expected)
            : null;
    }

    /// <summary>
    /// A certificate as a Certification Authority issues one for a web server, the same on every
    /// run: fixed key, serial number and validity, and a PKCS#1 v1.5 signature.
    /// </summary>
    private static byte[] IssuedCertificateSample(RSA key)
    {
        CertificateRequest request = new("CN=www.example.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName("www.example.test");
        names.AddIpAddress(IPAddress.Parse("192.0.2.10"));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(Convert.FromHexString("0123456789ABCDEF0123456789ABCDEF01234567")));

        using X509Certificate2 certificate = request.Create(
            new X500DistinguishedName("CN=CONTOSO-ISSUING-CA"),
            X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pkcs1),
            new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero),
            new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero),
            [0x11, 0x19, 0x01]);

        return certificate.RawData;
    }

    private static string Name(Identifier identifier) =>
        (identifier.Type is IdentifierType.Dns ? "dns:" : "ip:") + identifier.Value;
}
