using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// CSR content beside the Identifiers that finalization refuses over HTTP before anything reaches
/// the Certification Authority (RFC 8555 §7.4): every kind of subject alternative name other than
/// a DNS name or an IP address, the Certificate Template name extension, and an extension asked
/// for twice. Each refusal is badCSR, submits nothing and leaves the stored state as it was.
/// </summary>
public sealed class CsrNonNameContentTests
{
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static string BadCsr(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:badCSR","detail":"{{detail}}","status":400}""";

    public static TheoryData<string> GeneralNameKinds() =>
    [
        "uniformResourceIdentifier",
        "directoryName",
        "registeredID",
        "x400Address",
        "ediPartyName",
        "otherName (not a user principal name)",
        "constructed dNSName",
    ];

    [Theory]
    [MemberData(nameof(GeneralNameKinds))]
    public async Task A_subject_alternative_name_of_any_other_kind_is_badCSR_before_the_Certification_Authority(string kind)
    {
        // RFC 5280 §4.2.1.6: only a primitive dNSName [2] and iPAddress [7] can be Identifiers;
        // an Offline Template would copy anything else into the certificate unproven (ADR 0001).
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.Customised(
            key,
            request => request.CertificateExtensions.Add(new X509Extension("2.5.29.17", AlternativeNamesWith(kind), false)));
        string before = await DatabaseState.OfAsync(harness, cancellationToken);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR's subject alternative names include a name of a kind other than a DNS name or an IP address, which this ACME Server cannot certify."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
    }

    [Fact]
    public async Task A_CSR_carrying_the_Certificate_Template_name_extension_is_badCSR_before_the_Certification_Authority()
    {
        // 1.3.6.1.4.1.311.20.2 (szOID_ENROLL_CERTTYPE_EXTENSION) names a template by its name; the
        // Order's profile decides the template, never the CSR.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        AsnWriter templateName = new(AsnEncodingRules.DER);
        templateName.WriteCharacterString(UniversalTagNumber.BMPString, "SubCA");
        byte[] csr = CertificateSigningRequests.Customised(
            key,
            request => request.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.311.20.2", templateName.Encode(), false)),
            DnsName);
        string before = await DatabaseState.OfAsync(harness, cancellationToken);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR carries an extension that names how the Certification Authority issues the certificate, which this ACME Server does not forward. Remove it; the profile decides that."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
    }

    [Fact]
    public async Task A_CSR_asking_for_an_extension_twice_is_badCSR_naming_it_before_the_Certification_Authority()
    {
        // #598: with two copies it is open which one this ACME Server checks and which one the
        // Certification Authority copies. CertificateRequest refuses to write such a CSR, so this
        // one is encoded by hand.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName(DnsName);
        byte[] alternativeNames = names.Build().RawData;
        byte[] csr = WithExtensions(key, ("2.5.29.17", alternativeNames), ("2.5.29.17", alternativeNames));
        string before = await DatabaseState.OfAsync(harness, cancellationToken);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR asks for the extension 2.5.29.17 more than once; a certificate carries each extension at most once. Request each extension once."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
    }

    /// <summary>The DER of GeneralNames holding the Order's DNS name and then one name of the given kind.</summary>
    private static byte[] AlternativeNamesWith(string kind)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            writer.WriteCharacterString(UniversalTagNumber.IA5String, DnsName, new Asn1Tag(TagClass.ContextSpecific, 2));

            switch (kind)
            {
                case "uniformResourceIdentifier":
                    writer.WriteCharacterString(UniversalTagNumber.IA5String, "https://www.example.test/", new Asn1Tag(TagClass.ContextSpecific, 6));
                    break;
                case "directoryName":
                    // Name is a CHOICE, so its tag is explicit.
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, isConstructed: true)))
                    {
                        writer.WriteEncodedValue(new X500DistinguishedName("CN=Administrator, DC=example, DC=test").RawData);
                    }

                    break;
                case "registeredID":
                    writer.WriteObjectIdentifier("1.3.6.1.4.1.311.21.8", new Asn1Tag(TagClass.ContextSpecific, 8));
                    break;
                case "x400Address":
                    // ORAddress with empty built-in standard attributes.
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3, isConstructed: true)))
                    using (writer.PushSequence())
                    {
                    }

                    break;
                case "ediPartyName":
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 5, isConstructed: true)))
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
                    {
                        writer.WriteCharacterString(UniversalTagNumber.UTF8String, "example");
                    }

                    break;
                case "otherName (not a user principal name)":
                    // id-on-dnsSRV (RFC 4985), a name a DNS administrator might think a Challenge proves.
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                    {
                        writer.WriteObjectIdentifier("1.3.6.1.5.5.7.8.7");

                        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                        {
                            writer.WriteCharacterString(UniversalTagNumber.IA5String, "_ldap.example.test");
                        }
                    }

                    break;
                case "constructed dNSName":
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true)))
                    {
                        writer.WriteCharacterString(UniversalTagNumber.IA5String, "admin.example.test");
                    }

                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(kind));
            }
        }

        return writer.Encode();
    }

    /// <summary>A CSR with no subject whose PKCS#9 extension request holds the extensions exactly as given, duplicates included.</summary>
    private static byte[] WithExtensions(ECDsa key, params (string Oid, byte[] Value)[] extensions)
    {
        AsnWriter info = new(AsnEncodingRules.DER);

        using (info.PushSequence())
        {
            info.WriteInteger(0);
            info.WriteEncodedValue(new X500DistinguishedName(string.Empty).RawData);
            info.WriteEncodedValue(key.ExportSubjectPublicKeyInfo());

            using (info.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0)))
            using (info.PushSequence())
            {
                info.WriteObjectIdentifier("1.2.840.113549.1.9.14");

                using (info.PushSetOf())
                using (info.PushSequence())
                {
                    foreach ((string oid, byte[] value) in extensions)
                    {
                        using (info.PushSequence())
                        {
                            info.WriteObjectIdentifier(oid);
                            info.WriteOctetString(value);
                        }
                    }
                }
            }
        }

        byte[] signed = info.Encode();
        AsnWriter request = new(AsnEncodingRules.DER);

        using (request.PushSequence())
        {
            request.WriteEncodedValue(signed);

            using (request.PushSequence())
            {
                request.WriteObjectIdentifier("1.2.840.10045.4.3.2");
            }

            request.WriteBitString(key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }

        return request.Encode();
    }
}
