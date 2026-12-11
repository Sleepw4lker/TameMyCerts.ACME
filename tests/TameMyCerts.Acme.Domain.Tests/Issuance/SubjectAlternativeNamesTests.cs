using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// The one reader of subject alternative names, shared by the check before submission and the
/// verification after issuance (ADR 0014). Because both use it, a mistake in it is invisible to
/// both, so what it reads is pinned here.
/// </summary>
public sealed class SubjectAlternativeNamesTests
{
    private static X509SubjectAlternativeNameExtension Extension(Action<SubjectAlternativeNameBuilder> names)
    {
        SubjectAlternativeNameBuilder builder = new();
        names(builder);

        return new X509SubjectAlternativeNameExtension(builder.Build().RawData);
    }

    [Fact]
    public void Reads_the_names_of_every_extension_not_only_the_first()
    {
        // A regression to "the first extension only" would let a name ride in a second extension
        // that the Order never covered, and the verification after issuance would not see it either.
        X509SubjectAlternativeNameExtension first = Extension(names => names.AddDnsName("www.example.test"));
        X509SubjectAlternativeNameExtension second = Extension(names =>
        {
            names.AddDnsName("evil.example.test");
            names.AddIpAddress(IPAddress.Parse("192.0.2.10"));
        });

        string? fault = SubjectAlternativeNames.TryRead([first, second], out IReadOnlySet<Identifier> identifiers);

        Assert.Null(fault);
        Assert.Equal(
            new HashSet<Identifier>
            {
                new(IdentifierType.Dns, "www.example.test"),
                new(IdentifierType.Dns, "evil.example.test"),
                new(IdentifierType.Ip, "192.0.2.10"),
            },
            identifiers);
    }

    [Fact]
    public void A_name_of_another_kind_in_a_later_extension_is_a_fault_after_the_names_before_it_were_read()
    {
        X509SubjectAlternativeNameExtension first = Extension(names => names.AddDnsName("www.example.test"));
        X509SubjectAlternativeNameExtension second = Extension(names => names.AddUserPrincipalName("admin@example.test"));

        string? fault = SubjectAlternativeNames.TryRead([first, second], out IReadOnlySet<Identifier> identifiers);

        Assert.Equal(
            "subject alternative names include a name of a kind other than a DNS name or an IP address, which this ACME Server cannot certify",
            fault);
        Assert.Equal([new Identifier(IdentifierType.Dns, "www.example.test")], identifiers);
    }

    [Fact]
    public void A_CSR_carrying_two_subject_alternative_name_extensions_is_refused_before_its_names_are_read()
    {
        // The platform loads both copies; the ACME Server and the Certification Authority could each
        // read a different one, so the CSR is refused (ADR 0087). The reader above still reads every
        // extension, because the verification after issuance (ADR 0014) reads issued certificates.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(Extension(names => names.AddDnsName("www.example.test")));
        request.CertificateExtensions.Add(Extension(names => names.AddDnsName("evil.example.test")));

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(request.CreateSigningRequest(), new FakeKeyAlgorithmSupport());

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR asks for the extension 2.5.29.17 more than once; a certificate carries each extension at most once. Request each extension once.",
            result.Detail);
    }

    [Fact]
    public void Refuses_a_sixteen_byte_IPv4_mapped_address_as_an_Identifier_would_be_refused()
    {
        // A 4-byte iPAddress is the IPv4 Identifier. The 16-byte ::ffff: spelling of the same host is
        // read through Identifier.Parse like every other name, and refused as it is at newOrder.
        X509SubjectAlternativeNameExtension fourBytes = Extension(names => names.AddIpAddress(IPAddress.Parse("192.0.2.10")));
        X509SubjectAlternativeNameExtension sixteenBytes = Extension(names => names.AddIpAddress(IPAddress.Parse("::ffff:192.0.2.10")));

        string? fromFourFault = SubjectAlternativeNames.TryRead([fourBytes], out IReadOnlySet<Identifier> fromFour);
        string? fromSixteenFault = SubjectAlternativeNames.TryRead([sixteenBytes], out _);

        Assert.Null(fromFourFault);
        Assert.Equal([new Identifier(IdentifierType.Ip, "192.0.2.10")], fromFour);
        Assert.Equal(
            "subject alternative names include '::ffff:192.0.2.10', which this ACME Server cannot certify: "
                + "'::ffff:192.0.2.10' is an IPv4 address written as an IPv4-mapped IPv6 address; order it as '192.0.2.10'",
            fromSixteenFault);
    }

    [Fact]
    public void An_IP_address_entry_of_neither_four_nor_sixteen_bytes_is_a_fault_that_says_so()
    {
        // SEQUENCE { [7] five octets }: an iPAddress no address family has. The platform refuses to
        // build the extension from such bytes, but hands it over from a certificate undecoded.
        using TestPki pki = new();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 certificate = TestPki.IssueWithRawNames(
            pki.Issuing, new PublicKey(key), [0x30, 0x07, 0x87, 0x05, 0xC0, 0x00, 0x02, 0x0A, 0x01]);

        string? fault = SubjectAlternativeNames.TryRead(certificate.Extensions, out _);

        Assert.Equal("subject alternative names include an IP address that is neither IPv4 nor IPv6", fault);
    }

    [Fact]
    public void Reading_the_entries_of_no_extension_is_refused_as_a_missing_argument()
    {
        ArgumentNullException refused = Assert.Throws<ArgumentNullException>(() => SubjectAlternativeNames.ReadEntries(null!));

        Assert.Equal("extension", refused.ParamName);
    }

    [Fact]
    public void Reads_the_entries_of_one_extension_in_order_whatever_their_kind()
    {
        // The tls-alpn-01 Validation Certificate is judged on these entries too, so the order, the
        // kinds and the values are what this reader hands on, not a judgement.
        X509SubjectAlternativeNameExtension extension = Extension(names =>
        {
            names.AddDnsName("www.example.test");
            names.AddEmailAddress("admin@example.test");
            names.AddIpAddress(IPAddress.Parse("2001:db8::1"));
        });

        IReadOnlyList<GeneralName>? entries = SubjectAlternativeNames.ReadEntries(extension);

        Assert.Equal(
            [
                new GeneralName(GeneralNameKind.DnsName, "www.example.test"),
                new GeneralName(GeneralNameKind.Other, null),
                new GeneralName(GeneralNameKind.IpAddress, "2001:db8::1"),
            ],
            entries);
    }

    [Fact]
    public void Reads_no_entries_from_an_extension_with_bytes_after_its_names()
    {
        // SEQUENCE { dNSName www.example.test }, then an encoded NULL.
        X509Extension extension = new("2.5.29.17", Convert.FromBase64String("MBKCEHd3dy5leGFtcGxlLnRlc3QFAA=="), critical: false);

        Assert.Null(SubjectAlternativeNames.ReadEntries(extension));
    }

    [Fact]
    public void Bytes_after_the_names_are_not_valid_DER()
    {
        // SEQUENCE { dNSName www.example.test }, then an empty OCTET STRING: RFC 5280 §4.1 has
        // extnValue hold exactly the DER of the extension, and the platform's decoder refuses it.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] csr = TestPki.SigningRequestWithRawNames(key, Convert.FromBase64String("MBKCEHd3dy5leGFtcGxlLnRlc3QEAA=="));
        var request = CertificateRequest.LoadSigningRequest(csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

        string? fault = SubjectAlternativeNames.TryRead(request.CertificateExtensions, out _);

        Assert.Equal("subject alternative names extension is not valid DER", fault);
    }
}
