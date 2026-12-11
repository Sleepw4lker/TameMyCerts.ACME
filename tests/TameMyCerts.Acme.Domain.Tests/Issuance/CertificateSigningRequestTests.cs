using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// Reading a CSR at the edges the HTTP seam does not reach: subjects no client sends but a
/// hand-built request could.
/// </summary>
public sealed class CertificateSigningRequestTests
{
    private const string CommonNameOid = "2.5.4.3";
    private const string OrganizationOid = "2.5.4.10";
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    private static FakeKeyAlgorithmSupport Support => new();

    [Fact]
    public void Reads_the_names_canonically_the_key_and_the_hash()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequest(
            key,
            new X500DistinguishedName(string.Empty),
            ["www.example.test", "*.example.test"],
            [IPAddress.Parse("2001:db8:0:0:0:0:0:1")]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.True(result.IsValid);
        Assert.Equal(
            new HashSet<Identifier>
            {
                new(IdentifierType.Dns, "www.example.test"),
                new(IdentifierType.Dns, "*.example.test"),
                new(IdentifierType.Ip, "2001:db8::1"),
            },
            result.Request.Identifiers);
        Assert.Same(bytes, result.Request.Bytes);
        Assert.Equal(key.ExportSubjectPublicKeyInfo(), result.Request.SubjectPublicKeyInfo);
        Assert.True(result.Request.IsFor(key.ExportSubjectPublicKeyInfo()));
        Assert.Equal(KeyAlgorithm.EcdsaP256, result.Request.Key.Algorithm);
        Assert.Empty(result.Request.RequestedExtendedKeyUsages);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(bytes)), result.Request.Hash);
    }

    [Fact]
    public void A_CSR_is_for_its_RSA_key_however_the_algorithm_identifier_is_encoded()
    {
        // rsaEncryption with the NULL parameters left out is the same key in an encoding two octets
        // shorter than the platform's own, which a comparison of encodings would take for another key.
        using var key = RSA.Create(2048);
        using var other = RSA.Create(2048);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            TestPki.SigningRequestWithoutNullParameters(key, "www.example.test"), Support);

        Assert.True(result.IsValid);
        Assert.NotEqual(key.ExportSubjectPublicKeyInfo().Length, result.Request.SubjectPublicKeyInfo.Length);
        Assert.True(result.Request.IsFor(key.ExportSubjectPublicKeyInfo()));
        Assert.False(result.Request.IsFor(other.ExportSubjectPublicKeyInfo()));
    }

    [Fact]
    public void Reads_the_extended_key_usages_the_CSR_asks_for()
    {
        using var key = RSA.Create(2048);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(ServerAuthentication), new Oid(ClientAuthentication)],
            critical: false));

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(request.CreateSigningRequest(), Support);

        Assert.True(result.IsValid);
        Assert.Equal(new HashSet<string> { ServerAuthentication, ClientAuthentication }, result.Request.RequestedExtendedKeyUsages);
        Assert.Equal(KeyAlgorithm.Rsa, result.Request.Key.Algorithm);
        Assert.Equal(2048, result.Request.Key.RsaKeySize);
        Assert.False(result.Request.IsFor(other.ExportSubjectPublicKeyInfo()));
    }

    [Fact]
    public void A_key_of_an_algorithm_no_template_can_be_matched_against_is_refused_naming_it()
    {
        // A named curve, but not one an AD CS template can state.
        using var key = ECDsa.Create(ECCurve.CreateFromFriendlyName("brainpoolP256r1"));
        byte[] bytes = TestPki.SigningRequest(key, new X500DistinguishedName(string.Empty), ["www.example.test"]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.StartsWith("The CSR's key is of an algorithm this ACME Server does not support (1.2.840.10045.2.1 on curve", result.Detail);
        Assert.EndsWith("Use an RSA, ECDSA P-256, P-384 or P-521, or ML-DSA key.", result.Detail);
    }

    [Fact]
    public void An_ML_DSA_CSR_is_refused_with_a_reason_on_a_host_that_cannot_verify_its_signature()
    {
        // Read from the encoding before the platform is asked, so the refusal names the key rather
        // than whatever CNG without post-quantum support would throw.
        FakeKeyAlgorithmSupport support = new();
        support.Unverifiable.Add(KeyAlgorithm.MlDsa65);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(MlDsaFixture.SigningRequest, support);

        Assert.False(result.IsValid);
        Assert.StartsWith("The CSR's key is ML-DSA-65, and this host cannot verify its signature: Windows Server 2025", result.Detail);
    }

    [Fact]
    public void An_ML_DSA_CSR_is_read_and_its_signature_verified_where_the_host_can()
    {
        Assert.SkipUnless(MLDsa.IsSupported, "This host's CNG has no post-quantum support.");

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(MlDsaFixture.SigningRequest, Support);

        Assert.True(result.IsValid);
        Assert.Equal(KeyAlgorithm.MlDsa65, result.Request.Key.Algorithm);
        Assert.Equal([new Identifier(IdentifierType.Dns, "www.example.test")], result.Request.Identifiers);
        Assert.Equal(MlDsaFixture.SubjectPublicKeyInfo, result.Request.SubjectPublicKeyInfo);
    }

    [Fact]
    public void A_CSR_whose_signature_does_not_verify_is_refused_after_its_key_was_read()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] tampered = TestPki.SigningRequest(key, new X500DistinguishedName(string.Empty), ["www.example.test"]);
        tampered[^1] ^= 0x01;

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(tampered, Support);

        // The platform's words go to the Diagnostic Log, not to the client (ADR 0086).
        Assert.False(result.IsValid);
        Assert.Equal("The CSR could not be read, or its signature does not verify.", result.Detail);
        Assert.IsType<CryptographicException>(result.Cause, exactMatch: false);
        Assert.DoesNotContain(result.Cause.Message, result.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Bytes_that_are_not_a_CSR_at_all_are_refused_the_same_way()
    {
        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse([0x30, 0x00], Support);

        Assert.False(result.IsValid);
        Assert.Equal("The CSR could not be read, or its signature does not verify.", result.Detail);
        Assert.IsType<CryptographicException>(result.Cause, exactMatch: false);
    }

    [Fact]
    public void A_CSR_naming_nothing_is_read_with_no_Identifiers()
    {
        // Finalization then refuses it as not naming the Order's Identifiers; reading it is not
        // where that decision is made.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequest(key, new X500DistinguishedName(string.Empty), []);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.True(result.IsValid);
        Assert.Empty(result.Request.Identifiers);
    }

    [Fact]
    public void An_all_numeric_DNS_name_is_refused_as_newOrder_refuses_it()
    {
        // Every resolver and URL parser reads '1234' as the IPv4 address 0.0.4.210, so no Order can
        // name it as a DNS name; a CSR that does is told why, in newOrder's words.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequest(key, new X500DistinguishedName("CN=1234"), ["1234"]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR's subject alternative names include '1234', which this ACME Server cannot certify: "
            + "'1234' reads as the IPv4 address 0.0.4.210 everywhere it is looked up, so it cannot be validated as a DNS name; "
            + "to order an address, send it with type 'ip' in dotted-decimal form.",
            result.Detail);
    }

    [Theory]
    [InlineData("www.example.test", true)]
    [InlineData("WWW.Example.Test", true)]
    [InlineData("192.0.2.10", true)]
    [InlineData("192.0.2.11", false)]
    [InlineData("other.example.test", false)]
    [InlineData("not a name!", false)]
    public void A_common_name_is_read_as_whichever_kind_of_name_it_is_and_must_repeat_a_subject_alternative_name(string commonName, bool accepted)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequest(
            key,
            new X500DistinguishedName($"CN={commonName}"),
            ["www.example.test"],
            [IPAddress.Parse("192.0.2.10")]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.Equal(accepted, result.IsValid);
    }

    [Theory]
    [InlineData("1.2.840.113549.1.1.4")]
    [InlineData("1.2.3.4")]
    public void A_signature_algorithm_the_platform_does_not_know_is_refused_naming_it(string oid)
    {
        using var key = RSA.Create(2048);
        byte[] bytes = SigningRequestWithAlgorithm(key, oid, HashAlgorithmName.SHA256);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            $"The CSR is signed with an algorithm the ACME Server cannot verify ({oid}); " +
            "sign it with SHA-256 or stronger and RSA PKCS#1 v1.5, RSA-PSS or ECDSA.",
            result.Detail);
    }

    [Fact]
    public void A_CSR_signed_with_SHA_1_is_accepted_because_the_platform_verifies_it()
    {
        // .NET refuses to create a SHA-1 CSR itself, so the algorithm identifier is written by hand.
        using var key = RSA.Create(2048);
        byte[] bytes = SigningRequestWithAlgorithm(key, "1.2.840.113549.1.1.5", HashAlgorithmName.SHA1);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.True(result.IsValid);
    }

    [Fact]
    public void An_IP_address_of_neither_length_is_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.WriteOctetString([192, 0, 2, 10, 0], new Asn1Tag(TagClass.ContextSpecific, 7));
        writer.PopSequence();
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509Extension("2.5.29.17", writer.Encode(), false));

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(request.CreateSigningRequest(), Support);

        Assert.False(result.IsValid);
        Assert.Equal("The CSR's subject alternative names include an IP address that is neither IPv4 nor IPv6.", result.Detail);
    }

    [Fact]
    public void Subject_alternative_names_whose_inner_length_overruns_the_extension_are_refused_not_thrown()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequestWithRawNames(key, [0x30, 0x04, 0x82, 0x0A, 0x61, 0x62]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.Equal("The CSR's subject alternative names extension is not valid DER.", result.Detail);
    }

    [Fact]
    public void A_DNS_name_that_is_not_IA5_is_refused_not_thrown()
    {
        // "ä.test" in UTF-8: the 0xC3 octet is outside IA5String.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequestWithRawNames(key, [0x30, 0x09, 0x82, 0x07, 0xC3, 0xA4, 0x2E, 0x74, 0x65, 0x73, 0x74]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.Equal("The CSR's subject alternative names extension is not valid DER.", result.Detail);
    }

    [Theory]
    // An object identifier whose length runs past the SEQUENCE (the probe of #997), bytes after the
    // SEQUENCE, an empty object identifier, and something other than a SEQUENCE.
    [InlineData(new byte[] { 0x30, 0x03, 0x06, 0x05, 0x2B })]
    [InlineData(new byte[] { 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x04, 0x00 })]
    [InlineData(new byte[] { 0x30, 0x02, 0x06, 0x00 })]
    [InlineData(new byte[] { 0x04, 0x00 })]
    public void An_extended_key_usage_extension_that_is_not_DER_is_refused_not_thrown(byte[] value)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName("www.example.test");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509Extension("2.5.29.37", value, false));

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(request.CreateSigningRequest(), Support);

        Assert.False(result.IsValid);
        Assert.Equal("The CSR's extended key usage extension is not valid DER.", result.Detail);
    }

    private static byte[] WithAttributeAndExtension(ECDsa key, string? attributeOid, string? extensionOid)
    {
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName("www.example.test");
        request.CertificateExtensions.Add(names.Build());

        if (extensionOid is not null)
        {
            request.CertificateExtensions.Add(new X509Extension(extensionOid, [0x30, 0x00], false));
        }

        if (attributeOid is not null)
        {
            AsnWriter value = new(AsnEncodingRules.DER);
            using (value.PushSequence())
            {
                value.WriteCharacterString(UniversalTagNumber.UTF8String, "SAN");
                value.WriteCharacterString(UniversalTagNumber.UTF8String, "upn=administrator@corp.example.test");
            }

            request.OtherRequestAttributes.Add(new AsnEncodedData(attributeOid, value.Encode()));
        }

        return request.CreateSigningRequest();
    }

    [Fact]
    public void The_extension_request_is_accepted_and_recorded_as_the_one_attribute()
    {
        // Every target client sends this attribute and no other (lab measurement, #1234), and the
        // Diagnostic Log records it at finalization.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            WithAttributeAndExtension(key, null, null),
            Support);

        Assert.True(result.IsValid);
        Assert.Equal(["1.2.840.113549.1.9.14"], result.Request.RequestAttributes);
    }

    [Fact]
    public void A_CSR_with_no_extension_and_no_attribute_records_no_attribute()
    {
        // Nothing to request, so no extension request either: the platform writes an empty set.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(request.CreateSigningRequest(), Support);

        Assert.True(result.IsValid);
        Assert.Empty(result.Request!.RequestAttributes);
    }

    [Fact]
    public void A_name_value_pair_request_attribute_is_refused()
    {
        // The Certification Authority reads these as request attributes, like the ones the submission sends (ADR 0087).
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            WithAttributeAndExtension(key, "1.3.6.1.4.1.311.13.2.1", null),
            Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR carries request attributes (name-value pairs), which this ACME Server does not forward: " +
            "the Certification Authority would read them as instructions. Remove them; the profile decides what is issued.",
            result.Detail);
    }

    [Fact]
    public void Extensions_in_the_Microsoft_certificate_extensions_attribute_are_refused()
    {
        // szOID_CERT_EXTENSIONS: the platform reads extensions from the PKCS#9 extension request only,
        // so a name or a template named here would reach the Certification Authority unchecked (ADR 0087).
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName("www.example.test");
        request.CertificateExtensions.Add(names.Build());
        SubjectAlternativeNameBuilder hidden = new();
        hidden.AddDnsName("victim.example.test");
        AsnWriter extensions = new(AsnEncodingRules.DER);
        using (extensions.PushSequence())
        {
            using (extensions.PushSequence())
            {
                extensions.WriteObjectIdentifier("2.5.29.17");
                extensions.WriteOctetString(hidden.Build().RawData);
            }
        }

        request.OtherRequestAttributes.Add(new AsnEncodedData("1.3.6.1.4.1.311.2.1.14", extensions.Encode()));

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(request.CreateSigningRequest(), Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR carries certificate extensions in the Microsoft attribute 1.3.6.1.4.1.311.2.1.14 (szOID_CERT_EXTENSIONS), " +
            "which this ACME Server cannot check and does not forward. " +
            "Put the extensions in the PKCS#9 extension request attribute (1.2.840.113549.1.9.14) instead.",
            result.Detail);
    }

    [Theory]
    [InlineData("1.3.6.1.4.1.311.21.7")]
    [InlineData("1.3.6.1.4.1.311.20.2")]
    public void A_certificate_template_extension_is_refused(string oid)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            WithAttributeAndExtension(key, null, oid),
            Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR carries an extension that names how the Certification Authority issues the certificate, which this ACME Server does not forward. " +
            "Remove it; the profile decides that.",
            result.Detail);
    }

    [Theory]
    [InlineData("3024A022060A2B060104018237190201A0140412532D312D352D32312D302D302D302D353030", false)]
    [InlineData("3024A022060A2B060104018237190201A0140412532D312D352D32312D302D302D302D353030", true)]
    [InlineData("3000", false)]
    public void The_security_identifier_extension_is_refused_whatever_it_holds(string valueHex, bool critical)
    {
        // Under strong certificate mapping a domain controller maps the certificate to the account it
        // names (S-1-5-21-0-0-0-500 here, the lab check's value), and no Challenge proves an account.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName("www.example.test");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.311.25.2", Convert.FromHexString(valueHex), critical));

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(request.CreateSigningRequest(), Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR carries the security identifier extension 1.3.6.1.4.1.311.25.2 (szOID_NTDS_CA_SECURITY_EXT), which this ACME Server does not forward: " +
            "it names an account, and control of an account is nothing a Challenge proves. Remove it; only DNS names and IP addresses can be certified.",
            result.Detail);
    }

    [Theory]
    [InlineData("1.3.6.1.4.1.311.25")]
    [InlineData("1.3.6.1.4.1.311.25.2.1")]
    public void An_extension_whose_identifier_only_resembles_the_security_identifier_extension_is_forwarded(string oid)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            WithAttributeAndExtension(key, null, oid),
            Support);

        Assert.True(result.IsValid);
    }

    [Theory]
    [InlineData("upn and e-mail", true, false)]
    [InlineData("upn and e-mail", true, true)]
    [InlineData("DNS name already proven", true, false)]
    [InlineData("nothing", true, false)]
    [InlineData("upn and e-mail", false, false)]
    public void The_obsolete_subject_alternative_name_extension_is_refused_whatever_it_holds(string holds, bool withNames, bool critical)
    {
        // szOID_SUBJECT_ALT_NAME (2.5.29.7): the platform does not decode it as subject alternative
        // names, so a user principal name in it would reach the certificate beside the proven DNS names.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256);

        if (withNames)
        {
            SubjectAlternativeNameBuilder names = new();
            names.AddDnsName("www.example.test");
            request.CertificateExtensions.Add(names.Build());
        }

        SubjectAlternativeNameBuilder legacy = new();

        if (holds is "upn and e-mail")
        {
            legacy.AddUserPrincipalName("administrator@corp.example.test");
            legacy.AddEmailAddress("administrator@corp.example.test");
        }
        else if (holds is "DNS name already proven")
        {
            legacy.AddDnsName("www.example.test");
        }

        request.CertificateExtensions.Add(new X509Extension("2.5.29.7", legacy.Build().RawData, critical));

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(request.CreateSigningRequest(), Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR's subject alternative names include the obsolete extension 2.5.29.7 (szOID_SUBJECT_ALT_NAME), " +
            "which Windows can read names from but this ACME Server does not: only the extension 2.5.29.17 may carry them.",
            result.Detail);
    }

    [Theory]
    [InlineData("2.5.29.18")]
    [InlineData("2.5.29.8")]
    [InlineData("2.5.29.70")]
    public void An_issuer_alternative_name_extension_or_an_identifier_that_only_resembles_the_obsolete_one_is_forwarded(string oid)
    {
        // An issuer alternative name names the issuer, not the subject: nothing authenticates the
        // subject by it, and a CA may write its own. Only 2.5.29.7 names the subject.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            WithAttributeAndExtension(key, null, oid),
            Support);

        Assert.True(result.IsValid);
    }

    [Theory]
    [InlineData("1.3.6.1.4.1.311.21.7")]
    [InlineData("2.5.29.17")]
    [InlineData("2.5.29.37")]
    public void An_extension_requested_more_than_once_is_refused_naming_it(string oid)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] value = oid switch
        {
            "2.5.29.17" => new SubjectAlternativeNameBuilder().Build().RawData,
            "2.5.29.37" => new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false).RawData,
            _ => [0x30, 0x00],
        };
        byte[] bytes = TestPki.SigningRequestWithExtensionRequests(key, [(oid, value), (oid, value)]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            $"The CSR asks for the extension {oid} more than once; a certificate carries each extension at most once. Request each extension once.",
            result.Detail);
    }

    [Fact]
    public void A_second_extension_request_attribute_is_refused_by_the_platform_and_so_by_the_ACME_Server()
    {
        // Pinned: Parse relies on the platform to refuse a CSR with two PKCS#9 extension requests,
        // so a Certificate Template extension in the second cannot go unchecked.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] names = new SubjectAlternativeNameBuilder().Build().RawData;
        byte[] bytes = TestPki.SigningRequestWithExtensionRequests(
            key,
            [("2.5.29.17", names)],
            [("1.3.6.1.4.1.311.21.7", [0x30, 0x00])]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.Equal("The CSR could not be read, or its signature does not verify.", result.Detail);
    }

    [Theory]
    [InlineData("1.3.6.1.4.1.311.13.2.3")] // the operating system version
    [InlineData("1.3.6.1.4.1.311.21.20")] // the client information
    [InlineData("1.3.6.1.4.1.311.13.2.2")] // the CSP information
    public void The_request_attributes_Windows_clients_add_are_accepted(string oid)
    {
        // What CertEnroll and certreq add: a record the Certification Authority keeps, not an
        // instruction it follows, accepted so that a CSR built with the Windows API works (ADR 0087).
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            WithAttributeAndExtension(key, oid, null),
            Support);

        Assert.True(result.IsValid);
        Assert.Equal(["1.2.840.113549.1.9.14", oid], result.Request.RequestAttributes.Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_CSR_built_with_the_Windows_enrollment_API_is_accepted_and_read_as_it_is(bool rsa)
    {
        // CertEnroll's own encoding (WindowsApiSigningRequests): its attributes in CertEnroll's order,
        // not sorted, and an extension request with the names and a subject key identifier.
        byte[] bytes = rsa ? WindowsApiSigningRequests.Rsa2048 : WindowsApiSigningRequests.EcdsaP256;

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.True(result.IsValid);
        Assert.Equal(
            WindowsApiSigningRequests.Names.Select(name => new Identifier(IdentifierType.Dns, name)),
            result.Request.IdentifiersInOrder);
        Assert.Equal(WindowsApiSigningRequests.Attributes, result.Request.RequestAttributes);
        Assert.Equal(rsa ? KeyAlgorithm.Rsa : KeyAlgorithm.EcdsaP256, result.Request.Key.Algorithm);
        Assert.Equal(rsa ? 2048 : 0, result.Request.Key.RsaKeySize);
        Assert.Empty(result.Request.RequestedExtendedKeyUsages);
        Assert.Equal(bytes, result.Request.Bytes);
    }

    [Theory]
    [InlineData("1.3.6.1.4.1.311.13.1")] // the renewal certificate
    [InlineData("1.2.840.113549.1.9.7")] // the PKCS#9 challenge password
    [InlineData("1.3.6.1.4.1.99999.1")] // anything nobody has measured
    public void Every_other_request_attribute_is_refused_naming_it(string oid)
    {
        // The allowlist (ADR 0087): no measured client sends another attribute, and what the
        // Certification Authority makes of one is its policy module's business, not the profile's.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            WithAttributeAndExtension(key, oid, null),
            Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            $"The CSR carries the request attribute {oid}, which this ACME Server does not forward. Remove it; the profile decides " +
            "what is issued. Of the attributes, only the extension request (1.2.840.113549.1.9.14) and those Windows' enrollment API adds are accepted.",
            result.Detail);
    }

    [Fact]
    public void A_refused_attribute_is_named_cut_to_what_a_problem_detail_echoes()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string oid = "1.3.6.1.4.1." + string.Join('.', Enumerable.Range(1, 40));

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            WithAttributeAndExtension(key, oid, null),
            Support);

        Assert.False(result.IsValid);
        Assert.StartsWith($"The CSR carries the request attribute {oid[..64]}..., which", result.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void A_multi_valued_subject_component_is_refused()
    {
        // RFC 5280 allows a relative distinguished name with several attributes. No client sends
        // one, and an Offline Template would copy it into the subject; it is refused
        // rather than read.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequest(
            key,
            Subject(writer =>
            {
                writer.PushSetOf();
                Attribute(writer, CommonNameOid, "other.example.test");
                Attribute(writer, OrganizationOid, "Contoso");
                writer.PopSetOf();
            }),
            ["www.example.test"]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR's subject has a multi-valued component, which this ACME Server does not accept. Use one attribute per component.",
            result.Detail);
    }

    [Fact]
    public void A_common_name_that_is_not_a_string_is_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequest(
            key,
            Subject(writer =>
            {
                writer.PushSetOf();
                writer.PushSequence();
                writer.WriteObjectIdentifier(CommonNameOid);
                writer.WriteOctetString([0x01, 0x02]);
                writer.PopSequence();
                writer.PopSetOf();
            }),
            ["www.example.test"]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.StartsWith("The CSR's common name '' is not among its subject alternative names.", result.Detail);
    }

    [Fact]
    public void A_common_name_that_is_not_a_valid_PrintableString_is_refused_not_thrown()
    {
        // PrintableString "www.example.|est": '|' is outside PrintableString's alphabet.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X500DistinguishedName subject = Subject(writer =>
        {
            using (writer.PushSetOf())
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(CommonNameOid);
                writer.WriteEncodedValue([0x13, 0x10, .. "www.example.|est"u8]);
            }
        });
        byte[] bytes = TestPki.SigningRequest(key, subject, ["www.example.test"], []);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.StartsWith("The CSR's subject", result.Detail);
    }

    [Fact]
    public void A_component_other_than_the_common_name_whose_value_cannot_be_decoded_is_refused_not_thrown()
    {
        // Every component's value is decoded, not only the common name's, so that an organization
        // whose PrintableString holds '|' is refused like the common name above, not passed on.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X500DistinguishedName subject = Subject(writer =>
        {
            using (writer.PushSetOf())
            {
                Attribute(writer, CommonNameOid, "www.example.test");
            }

            using (writer.PushSetOf())
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(OrganizationOid);
                writer.WriteEncodedValue([0x13, 0x07, .. "Con|oso"u8]);
            }
        });
        byte[] bytes = TestPki.SigningRequest(key, subject, ["www.example.test"], []);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.Equal("The CSR's subject is not a well-formed distinguished name.", result.Detail);
    }

    [Fact]
    public void An_empty_common_name_is_accepted_as_if_it_were_absent()
    {
        // The subject simple-acme 2.4.1 writes for an Order of IP Identifiers only: a common name
        // whose UTF8String is zero-length. ADCS leaves it out of the certificate it issues.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequest(
            key,
            new X500DistinguishedName(Convert.FromHexString("300b3109300706035504030c00")),
            [],
            [IPAddress.Parse("192.0.2.10")]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.True(result.IsValid);
        Assert.Equal([new Identifier(IdentifierType.Ip, "192.0.2.10")], result.Request.Identifiers);
    }

    [Fact]
    public void A_common_name_of_only_white_space_is_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequest(
            key,
            Subject(writer =>
            {
                writer.PushSetOf();
                Attribute(writer, CommonNameOid, " ");
                writer.PopSetOf();
            }),
            [],
            [IPAddress.Parse("192.0.2.10")]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.StartsWith("The CSR's common name '", result.Detail);
    }

    [Theory]
    [InlineData("010203")]
    [InlineData("040100")]
    [InlineData("3000")]
    public void An_RSA_public_key_that_is_not_an_RSAPublicKey_is_refused_rather_than_thrown(string keyBits)
    {
        // The platform loads such a CSR without decoding the key; the signature is never reached.
        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            SigningRequestWithRsaKeyBits(Convert.FromHexString(keyBits)),
            Support);

        Assert.False(result.IsValid);
        Assert.Equal("The CSR's public key is not a well-formed key of its algorithm.", result.Detail);
    }

    [Theory]
    // A point that is not on P-256.
    [InlineData("not on curve")]
    // A compressed point: valid SEC 1, which CNG does not import.
    [InlineData("compressed")]
    // A point of the wrong length for the curve.
    [InlineData("short")]
    // The point at infinity.
    [InlineData("infinity")]
    public void An_EC_key_that_is_not_a_point_of_its_curve_is_refused_as_a_key_not_as_its_signature_algorithm(string point)
    {
        // CNG throws NotSupportedException for some points it cannot import, which Parse takes for an
        // unknown signature algorithm and answers by telling the client to sign with ECDSA, which it did.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] honest = key.ExportSubjectPublicKeyInfo();
        ECParameters parameters = key.ExportParameters(false);
        byte[] keyBits = point switch
        {
            "not on curve" => [0x04, .. parameters.Q.X!, .. Flipped(parameters.Q.Y!)],
            "compressed" => [(byte)(0x02 | (parameters.Q.Y![^1] & 1)), .. parameters.Q.X!],
            "short" => [0x04, .. parameters.Q.X!],
            _ => [0x00],
        };

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            SigningRequestForKey(key, WithKeyBits(honest, keyBits)),
            Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR's public key is not a well-formed key of its algorithm. Its point must be an uncompressed point on its curve.",
            result.Detail);
    }

    [Theory]
    // An exponent of 1: every "signature" is the padded hash itself, so anyone can make one.
    // AccountKey.ParseCertificateKey holds a certificate key to e >= 3 for this reason.
    [InlineData("01", "The RSA public exponent must be at least 3.")]
    // An exponent longer than CNG imports: AccountKey refuses more than 8 octets because CNG throws.
    [InlineData("010000000000000001", "The RSA public exponent must be at most 64 bits.")]
    public void An_RSA_key_with_an_exponent_that_is_not_a_real_key_is_refused_not_thrown(string exponentHex, string fault)
    {
        using var key = RSA.Create(2048);
        RSAParameters parameters = key.ExportParameters(false);
        byte[] exponent = Convert.FromHexString(exponentHex);
        AsnWriter rsaPublicKey = new(AsnEncodingRules.DER);
        rsaPublicKey.PushSequence();
        rsaPublicKey.WriteIntegerUnsigned(parameters.Modulus);
        rsaPublicKey.WriteIntegerUnsigned(exponent);
        rsaPublicKey.PopSequence();
        byte[] info = RsaCertificationRequestInfo(rsaPublicKey.Encode());

        // With e = 1 the signature that verifies is the PKCS#1 v1.5 encoding of the hash; for the
        // long exponent the real key's signature, which CNG never gets to check.
        byte[] signature = exponentHex is "01"
            ? Pkcs1Encoding(SHA256.HashData(info), parameters.Modulus!.Length)
            : key.SignData(info, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            SignedRequest(info, "1.2.840.113549.1.1.11", nullParameters: true, signature),
            Support);

        Assert.False(result.IsValid);
        Assert.Equal("The CSR's public key is not a well-formed key of its algorithm. " + fault, result.Detail);
    }

    [Fact]
    public void An_RSA_key_whose_modulus_is_a_negative_INTEGER_is_refused()
    {
        // RFC 8017 A.1.1: the modulus is a positive INTEGER. Without its leading zero octet a
        // 2048-bit modulus reads as negative, and what size it is depends on who reads it.
        using RSA key = RsaKeyWhoseModulusIsMinimalAsNegativeInteger();
        RSAParameters parameters = key.ExportParameters(false);
        AsnWriter rsaPublicKey = new(AsnEncodingRules.DER);
        rsaPublicKey.PushSequence();
        rsaPublicKey.WriteInteger(parameters.Modulus);
        rsaPublicKey.WriteIntegerUnsigned(parameters.Exponent);
        rsaPublicKey.PopSequence();
        byte[] info = RsaCertificationRequestInfo(rsaPublicKey.Encode());

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            SignedRequest(info, "1.2.840.113549.1.1.11", nullParameters: true, key.SignData(info, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)),
            Support);

        Assert.False(result.IsValid, $"Accepted as RSA {(result.IsValid ? result.Request.Key.RsaKeySize : 0)}.");
        Assert.Equal("The CSR's public key is not a well-formed key of its algorithm. The RSA modulus must be positive.", result.Detail);
    }

    // A modulus whose first nine bits are all ones (about 1 key in 512) has no minimal DER
    // encoding as a negative INTEGER: AsnWriter.WriteInteger refuses it. Draw again until it has.
    private static RSA RsaKeyWhoseModulusIsMinimalAsNegativeInteger()
    {
        while (true)
        {
            var key = RSA.Create(2048);
            byte[] modulus = key.ExportParameters(false).Modulus!;
            if (modulus[0] != 0xFF || (modulus[1] & 0x80) == 0)
            {
                return key;
            }

            key.Dispose();
        }
    }

    public static TheoryData<string, string> WeakModuli => new()
    {
        { "Fermat", "has two prime factors close enough together to be found by Fermat's method" },
        { "ROCA", "has the structure of a key from a generator with the ROCA flaw (CVE-2017-15361), which can be factored" },
        { "small prime 3", "has the small prime factor 3" },
        { "small prime 751", "has the small prime factor 751" },
    };

    [Theory]
    [MemberData(nameof(WeakModuli))]
    public void An_RSA_key_whose_modulus_anyone_can_factor_is_refused_naming_the_weakness(string vector, string weakness)
    {
        RSAParameters key = vector switch
        {
            "Fermat" => WeakRsaKeys.FermatWeak(),
            "ROCA" => WeakRsaKeys.RocaWeak(),
            "small prime 3" => WeakRsaKeys.SmallPrimeFactorKey(3),
            _ => WeakRsaKeys.SmallPrimeFactorKey(751),
        };
        byte[] bytes = WeakRsaKeys.SigningRequest(key, "www.example.test");

        // Signed with its own key: the platform verifies the signature, so the weakness is what refuses it.
        CertificateRequest.LoadSigningRequest(bytes, HashAlgorithmName.SHA256);
        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.Equal($"The modulus of the CSR's RSA key {weakness}; generate a new key.", result.Detail);
    }

    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(4096)]
    public void An_RSA_key_from_a_sound_generator_is_accepted_at_every_common_size(int bits)
    {
        using var key = RSA.Create(bits);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            WeakRsaKeys.SigningRequest(key.ExportParameters(includePrivateParameters: true), "www.example.test"),
            Support);

        Assert.True(result.IsValid, result.Detail);
        Assert.Equal(bits, result.Request.Key.RsaKeySize);
    }

    [Fact]
    public void An_RSA_key_with_a_prime_factor_just_above_the_small_prime_limit_is_accepted()
    {
        // The same construction as the small-prime vectors, so their refusal is the check's, not the construction's.
        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            WeakRsaKeys.SigningRequest(WeakRsaKeys.SmallPrimeFactorKey(757), "www.example.test"),
            Support);

        Assert.True(result.IsValid, result.Detail);
    }

    private static byte[] Flipped(byte[] value)
    {
        byte[] copy = [.. value];
        copy[^1] ^= 0x01;

        return copy;
    }

    /// <summary>The SubjectPublicKeyInfo with its key bits replaced.</summary>
    private static byte[] WithKeyBits(byte[] subjectPublicKeyInfo, byte[] keyBits)
    {
        AsnReader info = new AsnReader(subjectPublicKeyInfo, AsnEncodingRules.DER).ReadSequence();
        ReadOnlyMemory<byte> algorithm = info.ReadEncodedValue();
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.WriteEncodedValue(algorithm.Span);
        writer.WriteBitString(keyBits);
        writer.PopSequence();

        return writer.Encode();
    }

    /// <summary>A CSR naming www.example.test for the given SubjectPublicKeyInfo, signed with the EC key.</summary>
    private static byte[] SigningRequestForKey(ECDsa signer, byte[] subjectPublicKeyInfo)
    {
        SubjectAlternativeNameBuilder builder = new();
        builder.AddDnsName("www.example.test");
        byte[] info = CertificationRequestInfo(subjectPublicKeyInfo, builder.Build().RawData);

        return SignedRequest(info, "1.2.840.10045.4.3.2", nullParameters: false, signer.SignData(info, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
    }

    private static byte[] RsaCertificationRequestInfo(byte[] rsaPublicKey)
    {
        AsnWriter key = new(AsnEncodingRules.DER);
        key.PushSequence();
        key.PushSequence();
        key.WriteObjectIdentifier("1.2.840.113549.1.1.1");
        key.WriteNull();
        key.PopSequence();
        key.WriteBitString(rsaPublicKey);
        key.PopSequence();
        SubjectAlternativeNameBuilder builder = new();
        builder.AddDnsName("www.example.test");

        return CertificationRequestInfo(key.Encode(), builder.Build().RawData);
    }

    private static byte[] CertificationRequestInfo(byte[] subjectPublicKeyInfo, byte[] names)
    {
        AsnWriter info = new(AsnEncodingRules.DER);
        info.PushSequence();
        info.WriteInteger(0);
        info.WriteEncodedValue(new X500DistinguishedName(string.Empty).RawData);
        info.WriteEncodedValue(subjectPublicKeyInfo);
        info.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0));
        info.PushSequence();
        info.WriteObjectIdentifier("1.2.840.113549.1.9.14");
        info.PushSetOf();
        info.PushSequence();
        info.PushSequence();
        info.WriteObjectIdentifier("2.5.29.17");
        info.WriteOctetString(names);
        info.PopSequence();
        info.PopSequence();
        info.PopSetOf();
        info.PopSequence();
        info.PopSetOf(new Asn1Tag(TagClass.ContextSpecific, 0));
        info.PopSequence();

        return info.Encode();
    }

    private static byte[] SignedRequest(byte[] info, string signatureOid, bool nullParameters, byte[] signature)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.WriteEncodedValue(info);
        writer.PushSequence();
        writer.WriteObjectIdentifier(signatureOid);

        if (nullParameters)
        {
            writer.WriteNull();
        }

        writer.PopSequence();
        writer.WriteBitString(signature);
        writer.PopSequence();

        return writer.Encode();
    }

    /// <summary>EMSA-PKCS1-v1_5 of a SHA-256 hash (RFC 8017 §9.2), which is the signature itself when e = 1.</summary>
    private static byte[] Pkcs1Encoding(byte[] hash, int length)
    {
        byte[] digestInfoPrefix = Convert.FromHexString("3031300D060960864801650304020105000420");
        byte[] encoded = new byte[length];
        encoded[1] = 0x01;
        int padding = length - 3 - digestInfoPrefix.Length - hash.Length;
        encoded.AsSpan(2, padding).Fill(0xFF);
        digestInfoPrefix.CopyTo(encoded, 3 + padding);
        hash.CopyTo(encoded, 3 + padding + digestInfoPrefix.Length);

        return encoded;
    }


    /// <summary>
    /// A CSR for an rsaEncryption key whose key bits are the given bytes, with a signature of
    /// zeros: it is refused before the signature would be checked.
    /// </summary>
    private static byte[] SigningRequestWithRsaKeyBits(byte[] keyBits)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();

        // CertificationRequestInfo: version, an empty subject, the key, no attributes.
        writer.PushSequence();
        writer.WriteInteger(0);
        writer.PushSequence();
        writer.PopSequence();
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.1.1.1");
        writer.WriteNull();
        writer.PopSequence();
        writer.WriteBitString(keyBits);
        writer.PopSequence();
        writer.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0));
        writer.PopSetOf(new Asn1Tag(TagClass.ContextSpecific, 0));
        writer.PopSequence();

        // sha256WithRSAEncryption.
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.1.1.11");
        writer.WriteNull();
        writer.PopSequence();
        writer.WriteBitString(new byte[256]);
        writer.PopSequence();

        return writer.Encode();
    }

    private static byte[] SigningRequestWithAlgorithm(RSA key, string oid, HashAlgorithmName hash)
    {
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName("www.example.test");
        request.CertificateExtensions.Add(names.Build());

        return request.CreateSigningRequest(new LabelledSignatureGenerator(key, oid, hash));
    }

    /// <summary>Signs with the given hash and states any signature algorithm identifier the test wants the CSR to carry.</summary>
    private sealed class LabelledSignatureGenerator(RSA key, string oid, HashAlgorithmName hash) : X509SignatureGenerator
    {
        private readonly X509SignatureGenerator _inner = CreateForRSA(key, RSASignaturePadding.Pkcs1);

        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
        {
            AsnWriter writer = new(AsnEncodingRules.DER);
            writer.PushSequence();
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
            writer.PopSequence();

            return writer.Encode();
        }

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => _inner.SignData(data, hash);

        protected override PublicKey BuildPublicKey() => _inner.PublicKey;
    }

    private static X500DistinguishedName Subject(Action<AsnWriter> components)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        components(writer);
        writer.PopSequence();

        return new X500DistinguishedName(writer.Encode());
    }

    private static void Attribute(AsnWriter writer, string oid, string value)
    {
        writer.PushSequence();
        writer.WriteObjectIdentifier(oid);
        writer.WriteCharacterString(UniversalTagNumber.UTF8String, value);
        writer.PopSequence();
    }

    [Theory]
    [InlineData("www.example.test", "other.example.test")]
    [InlineData("other.example.test", "www.example.test")]
    public void Every_common_name_must_be_a_subject_alternative_name_not_only_the_first(string first, string second)
    {
        // A reader that takes one common name, the first or the last, would let the other through.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequest(
            key,
            Subject(writer =>
            {
                writer.PushSetOf();
                Attribute(writer, CommonNameOid, first);
                writer.PopSetOf();
                writer.PushSetOf();
                Attribute(writer, CommonNameOid, second);
                writer.PopSetOf();
            }),
            ["www.example.test"]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.StartsWith("The CSR's common name 'other.example.test' is not among its subject alternative names.", result.Detail);
    }

    [Fact]
    public void Several_common_names_are_refused_even_when_each_is_a_subject_alternative_name()
    {
        // An Offline Template would copy both into the certificate, which verification refuses
        // after issuance (ADR 0014); the same rule refuses the CSR up front.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bytes = TestPki.SigningRequest(
            key,
            Subject(writer =>
            {
                writer.PushSetOf();
                Attribute(writer, CommonNameOid, "www.example.test");
                writer.PopSetOf();
                writer.PushSetOf();
                Attribute(writer, CommonNameOid, "other.example.test");
                writer.PopSetOf();
            }),
            ["www.example.test", "other.example.test"]);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR's subject has more than one common name, which this ACME Server does not accept. " +
            "Give at most one, repeating one of the subject alternative names.",
            result.Detail);
    }

    [Theory]
    [InlineData("trailing")]
    [InlineData("indefinite")]
    public void A_CSR_that_is_not_exactly_one_DER_value_is_refused(string shape)
    {
        // The bytes go to the Certification Authority untouched (ADR 0001), so what it reads must be
        // exactly what was read here.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] der = TestPki.SigningRequest(key, new X500DistinguishedName(string.Empty), ["www.example.test"]);
        byte[] bytes = shape is "trailing" ? [.. der, 0x00, 0x00] : Indefinite(der);

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(bytes, Support);

        Assert.False(result.IsValid);
        Assert.StartsWith("The CSR could not be read", result.Detail);
    }

    /// <summary>The CSR's outer SEQUENCE rewritten with an indefinite length, which BER allows and DER does not.</summary>
    private static byte[] Indefinite(byte[] der)
    {
        ReadOnlyMemory<byte> contents = new AsnReader(der, AsnEncodingRules.DER).PeekContentBytes();

        return [0x30, 0x80, .. contents.Span, 0x00, 0x00];
    }

    [Theory]
    [InlineData("P-384", "not on curve")]
    [InlineData("P-384", "compressed")]
    [InlineData("P-384", "short")]
    [InlineData("P-384", "infinity")]
    [InlineData("P-521", "not on curve")]
    [InlineData("P-521", "compressed")]
    [InlineData("P-521", "short")]
    [InlineData("P-521", "infinity")]
    public void An_EC_key_that_is_not_a_point_of_its_curve_is_refused_as_a_key_on_P384_and_P521(string curve, string point)
    {
        // The P-256 cases above, on the other two curves: the check rests on the platform refusing
        // the point, so it is proven per curve.
        using var key = ECDsa.Create(curve is "P-384" ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521);
        ECParameters parameters = key.ExportParameters(false);
        byte[] keyBits = point switch
        {
            "not on curve" => [0x04, .. parameters.Q.X!, .. Flipped(parameters.Q.Y!)],
            "compressed" => [(byte)(0x02 | (parameters.Q.Y![^1] & 1)), .. parameters.Q.X!],
            "short" => [0x04, .. parameters.Q.X!],
            _ => [0x00],
        };

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            SigningRequestForKey(key, WithKeyBits(key.ExportSubjectPublicKeyInfo(), keyBits)),
            Support);

        Assert.False(result.IsValid);
        Assert.Equal(
            "The CSR's public key is not a well-formed key of its algorithm. Its point must be an uncompressed point on its curve.",
            result.Detail);
    }

    [Theory]
    [InlineData("P-384", "x + p")]
    [InlineData("P-384", "y + p")]
    [InlineData("P-384", "x = p")]
    [InlineData("P-521", "x + p")]
    [InlineData("P-521", "y + p")]
    [InlineData("P-521", "x = p")]
    [InlineData("P-521", "generated key, x + p")]
    [InlineData("P-521", "generated key, y + p")]
    public void An_EC_key_with_a_coordinate_at_or_above_the_field_prime_is_refused_as_a_key(string curve, string variant)
    {
        // The key fault, not the signature: for a generated P-521 key the CSR is signed by that very
        // key, so a platform that reduced the coordinate mod p would find it valid throughout.
        using var key = ECDsa.Create(curve is "P-384" ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521);
        ECParameters parameters = key.ExportParameters(false);
        byte[] keyBits = variant switch
        {
            "generated key, x + p" => [0x04, .. FieldPrimeCoordinates.Raised(curve, parameters.Q.X!), .. parameters.Q.Y!],
            "generated key, y + p" => [0x04, .. parameters.Q.X!, .. FieldPrimeCoordinates.Raised(curve, parameters.Q.Y!)],
            _ => RaisedPoint(curve, variant),
        };

        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(
            SigningRequestForKey(key, WithKeyBits(key.ExportSubjectPublicKeyInfo(), keyBits)),
            Support);

        Assert.Equal(
            "The CSR's public key is not a well-formed key of its algorithm. Its point must be an uncompressed point on its curve.",
            result.Detail);
    }

    private static byte[] RaisedPoint(string curve, string variant)
    {
        (_, _, byte[] x, byte[] y) = FieldPrimeCoordinates.Point(curve, variant);

        return [0x04, .. x, .. y];
    }
}
