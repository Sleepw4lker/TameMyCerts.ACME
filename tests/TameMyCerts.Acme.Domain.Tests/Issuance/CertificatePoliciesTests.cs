using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// The issuance policies a Request Agent Certificate carries, read from its certificate policies
/// extension: what a Certificate Template's <c>msPKI-RA-Policies</c> is matched against.
/// </summary>
public sealed class CertificatePoliciesTests
{
    private const string HighAssurance = "1.3.6.1.4.1.311.21.8.1.2.3.4.5.6.402";
    private const string MediumAssurance = "1.3.6.1.4.1.311.21.8.1.2.3.4.5.6.401";

    /// <summary>
    /// A certificate policies extension naming these policies, the first with a CPS qualifier as
    /// an AD CS issuance policy with a URL is written.
    /// </summary>
    private static X509Extension Extension(params string[] policies)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            for (int index = 0; index < policies.Length; index++)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(policies[index]);

                    if (index is 0)
                    {
                        using (writer.PushSequence())
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier("1.3.6.1.5.5.7.2.1");
                            writer.WriteCharacterString(UniversalTagNumber.IA5String, "http://pki.example.test/cps.html");
                        }
                    }
                }
            }
        }

        return new X509Extension(CertificatePolicies.ExtensionOid, writer.Encode(), critical: false);
    }

    private static X509Extension Raw(params byte[] value) => new(CertificatePolicies.ExtensionOid, value, critical: false);

    [Fact]
    public void Reads_every_policy_identifier_of_a_certificate_as_the_store_hands_it_over()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=Request Agent", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(Extension(HighAssurance, MediumAssurance));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        IReadOnlySet<string> policies = CertificatePolicies.Read(certificate.Extensions);

        Assert.Equal(new HashSet<string> { HighAssurance, MediumAssurance }, policies);
    }

    [Fact]
    public void A_certificate_without_the_extension_carries_no_issuance_policy()
    {
        X509Extension keyUsage = new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true);

        Assert.Empty(CertificatePolicies.Read([keyUsage]));
    }

    [Fact]
    public void The_anyPolicy_identifier_is_read_as_the_identifier_it_is_and_nothing_more()
    {
        Assert.Equal(
            new HashSet<string> { CertificatePolicies.AnyPolicy },
            CertificatePolicies.Read([Extension(CertificatePolicies.AnyPolicy)]));
    }

    [Theory]
    [InlineData(new byte[] { 0x04, 0x00 })]
    [InlineData(new byte[] { 0x30, 0x02, 0x06, 0x00 })]
    [InlineData(new byte[] { 0x30, 0x00, 0x05, 0x00 })]
    [InlineData(new byte[] { 0x30, 0x05 })]
    public void An_extension_that_cannot_be_read_counts_as_carrying_no_issuance_policy(byte[] value)
    {
        // A policy that cannot be seen is not one a signature can be relied on to carry, even when
        // another extension before it was read.
        Assert.Empty(CertificatePolicies.Read([Extension(HighAssurance), Raw(value)]));
    }
}
