using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// Arranging and verifying what a Certification Authority handed back, at the edges the HTTP
/// seam does not reach: chains a CA built short, a root that issues directly, and certificates
/// whose authority key identifier is shaped unusually.
/// </summary>
public sealed class IssuedCertificateTests : IDisposable
{
    // S-1-5-21-0-0-0-500 as szOID_NTDS_OBJECTSID in an otherName, the value the lab check sends.
    private const string SecurityIdentifierExtensionValue = "3024A022060A2B060104018237190201A0140412532D312D352D32312D302D302D302D353030";

    private static readonly DateTimeOffset s_crossNotBefore = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    private readonly TestPki _pki = new();
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose()
    {
        _pki.Dispose();
        _key.Dispose();
    }

    private static string Pem(X509Certificate2 certificate) => PemEncoding.WriteString("CERTIFICATE", certificate.RawData);

    private X509Certificate2 Leaf(X509Certificate2? issuer = null, X509AuthorityKeyIdentifierExtension? authorityKeyIdentifier = null) =>
        TestPki.Issue(issuer ?? _pki.Issuing, new PublicKey(_key), ["www.example.test"], authorityKeyIdentifier: authorityKeyIdentifier);

    private CertificateSigningRequest Request() =>
        CertificateSigningRequest.Parse(TestPki.SigningRequest(_key, new X500DistinguishedName(string.Empty), ["www.example.test"]), new FakeKeyAlgorithmSupport()).Request!;

    [Fact]
    public void Arranges_the_chain_from_the_certificate_up_and_leaves_the_root_out()
    {
        using X509Certificate2 leaf = Leaf();

        using var issued = IssuedCertificate.Load(leaf.RawData, [_pki.Root.RawData, leaf.RawData, _pki.Issuing.RawData]);

        Assert.Equal(leaf.RawData, issued.Certificate.RawData);
        Assert.Equal(leaf.SerialNumber, issued.SerialNumber);
        Assert.Equal(Pem(leaf) + "\n" + Pem(_pki.Issuing) + "\n", issued.PemChain);
        Assert.Equal(new DateTime(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc), issued.NotAfterUtc);
    }

    [Fact]
    public void Disposing_it_disposes_the_certificate()
    {
        using X509Certificate2 leaf = Leaf();
        var issued = IssuedCertificate.Load(leaf.RawData, [leaf.RawData, _pki.Issuing.RawData]);
        X509Certificate2 certificate = issued.Certificate;

        issued.Dispose();

        Assert.Equal(IntPtr.Zero, certificate.Handle);
    }

    [Fact]
    public void The_issuer_key_identifier_of_no_certificate_is_refused_as_an_argument()
    {
        Assert.Throws<ArgumentNullException>(() => IssuedCertificate.IssuerKeyIdentifierOf(null!));
    }

    [Fact]
    public void A_chain_handed_back_without_the_issuer_stops_at_the_certificate()
    {
        using X509Certificate2 leaf = Leaf();

        using var issued = IssuedCertificate.Load(leaf.RawData, [leaf.RawData]);

        Assert.Equal(Pem(leaf) + "\n", issued.PemChain);
    }

    [Fact]
    public void A_certificate_a_root_issued_directly_is_delivered_with_the_root()
    {
        // A single-tier PKI: without the root the chain would be the certificate alone, which
        // certbot, Posh-ACME and mod_md refuse after issuance. The root is a Chain Certificate here.
        using X509Certificate2 leaf = Leaf(_pki.Root);

        using var issued = IssuedCertificate.Load(leaf.RawData, [leaf.RawData, _pki.Root.RawData]);

        Assert.Equal(Pem(leaf) + "\n" + Pem(_pki.Root) + "\n", issued.PemChain);
        Assert.Equal([SHA256.HashData(_pki.Root.RawData)], issued.ChainCertificates.Select(chainCertificate => chainCertificate.Thumbprint));
    }

    [Fact]
    public void In_a_two_tier_PKI_a_root_whose_self_signature_verifies_stays_out_whichever_of_its_certificates_is_handed_back()
    {
        // After the root renewed with a new key, AD CS may hand back the new root, the old one and
        // the certificate linking the two. The issuing CA names neither key, so all three match it
        // by name; none of them is delivered above an intermediate.
        using var renewedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 renewedRoot = RenewedRoot(renewedKey);
        using X509Certificate2 link = SelfIssued(renewedKey, _pki.Root);
        using X509Certificate2 leaf = Leaf();

        using var issued = IssuedCertificate.Load(
            leaf.RawData, [link.RawData, leaf.RawData, renewedRoot.RawData, _pki.Issuing.RawData, _pki.Root.RawData]);

        Assert.Equal(Pem(leaf) + "\n" + Pem(_pki.Issuing) + "\n", issued.PemChain);
    }

    [Fact]
    public void A_self_issued_certificate_whose_signature_is_not_its_own_is_never_delivered_as_the_root()
    {
        // The certificate AD CS links a root's new key to its old one with: the root's name as
        // subject and issuer and the new key, signed by the old key. It names the issuer of a
        // certificate the renewed root issued directly, but it is no root.
        using var renewedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 renewedRoot = RenewedRoot(renewedKey);
        using X509Certificate2 link = SelfIssued(renewedKey, _pki.Root);
        using X509Certificate2 leaf = Leaf(renewedRoot, X509AuthorityKeyIdentifierExtension.CreateFromCertificate(renewedRoot, true, false));

        using var issued = IssuedCertificate.Load(leaf.RawData, [link.RawData, _pki.Root.RawData]);

        Assert.Equal(Pem(leaf) + "\n", issued.PemChain);
        Assert.Empty(issued.ChainCertificates);
    }

    [Fact]
    public void Of_several_certificates_that_name_a_root_s_key_the_self_signed_one_is_delivered()
    {
        // The link certificate comes first and matches by name and key identifier as well as the
        // renewed root does; only the renewed root verifies with its own key.
        using var renewedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 renewedRoot = RenewedRoot(renewedKey);
        using X509Certificate2 link = SelfIssued(renewedKey, _pki.Root);
        using X509Certificate2 leaf = Leaf(renewedRoot, X509AuthorityKeyIdentifierExtension.CreateFromCertificate(renewedRoot, true, false));

        using var issued = IssuedCertificate.Load(leaf.RawData, [link.RawData, renewedRoot.RawData, _pki.Root.RawData]);

        Assert.Equal(Pem(leaf) + "\n" + Pem(renewedRoot) + "\n", issued.PemChain);
    }

    [Fact]
    public void After_a_root_renewed_with_the_same_key_the_root_delivered_is_the_first_the_CA_handed_back()
    {
        // Both certificates of the root verify the certificate and themselves; the one AD CS handed
        // back first is delivered, and the cache then keeps delivering it (ADR 0022).
        using ECDsa rootKey = _pki.Root.GetECDsaPrivateKey()!;
        using X509Certificate2 renewedRoot = RenewedRoot(rootKey);
        using X509Certificate2 leaf = Leaf(_pki.Root);

        using var renewedFirst = IssuedCertificate.Load(leaf.RawData, [renewedRoot.RawData, _pki.Root.RawData]);
        using var originalFirst = IssuedCertificate.Load(leaf.RawData, [_pki.Root.RawData, renewedRoot.RawData]);

        Assert.Equal(Pem(leaf) + "\n" + Pem(renewedRoot) + "\n", renewedFirst.PemChain);
        Assert.Equal(Pem(leaf) + "\n" + Pem(_pki.Root) + "\n", originalFirst.PemChain);
    }

    /// <summary>The root renewed with the given key: its name, that key, self-signed.</summary>
    private X509Certificate2 RenewedRoot(ECDsa key)
    {
        CertificateRequest request = new(_pki.Root.SubjectName, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        return request.CreateSelfSigned(s_crossNotBefore, s_crossNotBefore.AddYears(20));
    }

    /// <summary>A certificate for the key under the root's own name, signed by the root's key: self-issued, not self-signed.</summary>
    private static X509Certificate2 SelfIssued(ECDsa key, X509Certificate2 root)
    {
        using ECDsa rootKey = root.GetECDsaPrivateKey()!;
        CertificateRequest request = new(root.SubjectName, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        return request.Create(
            root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey), s_crossNotBefore, s_crossNotBefore.AddYears(5), [0x0D]);
    }

    [Fact]
    public void After_a_CA_key_renewal_the_issuer_is_picked_by_key_identifier_not_by_name_alone()
    {
        // Two CA certificates share the subject; the certificate's authority key identifier says
        // which one signed it, and that is the one delivered.
        using X509Certificate2 renewed = _pki.RenewedIssuing();
        using X509Certificate2 leaf = Leaf(
            authorityKeyIdentifier: X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_pki.Issuing, true, false));

        using var issued = IssuedCertificate.Load(leaf.RawData, [renewed.RawData, _pki.Issuing.RawData, _pki.Root.RawData]);

        Assert.Equal(Pem(leaf) + "\n" + Pem(_pki.Issuing) + "\n", issued.PemChain);
    }

    [Fact]
    public void A_chain_whose_issuers_name_each_other_is_followed_once_round_and_stops()
    {
        // Two CA certificates, each naming the other as its issuer and neither self-signed: a chain
        // the CA mis-built. Each is added once, and the step back to the first is not taken.
        using var keyA = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var keyB = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X500DistinguishedName nameA = new("CN=Cross A");
        X500DistinguishedName nameB = new("CN=Cross B");
        using X509Certificate2 a = CrossCertificate(nameA, keyA, nameB, keyB, [0x0A]);
        using X509Certificate2 b = CrossCertificate(nameB, keyB, nameA, keyA, [0x0B]);
        using X509Certificate2 leaf = new CertificateRequest(new X500DistinguishedName("CN=leaf"), _key, HashAlgorithmName.SHA256)
            .Create(nameA, X509SignatureGenerator.CreateForECDsa(keyA), s_crossNotBefore, s_crossNotBefore.AddYears(1), [0x0C]);

        using var issued = IssuedCertificate.Load(leaf.RawData, [a.RawData, b.RawData]);

        Assert.Equal(Pem(leaf) + "\n" + Pem(a) + "\n" + Pem(b) + "\n", issued.PemChain);
    }

    private static X509Certificate2 CrossCertificate(
        X500DistinguishedName subject, ECDsa key, X500DistinguishedName issuer, ECDsa issuerKey, byte[] serialNumber)
    {
        CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));

        return request.Create(issuer, X509SignatureGenerator.CreateForECDsa(issuerKey), s_crossNotBefore, s_crossNotBefore.AddYears(5), serialNumber);
    }

    [Fact]
    public void A_chain_with_a_certificate_that_cannot_be_read_is_refused_whole()
    {
        using X509Certificate2 leaf = Leaf();

        Assert.Throws<CryptographicException>(() => IssuedCertificate.Load(leaf.RawData, [_pki.Issuing.RawData, [0x30, 0x00]]));
    }

    [Fact]
    public void A_certificate_or_chain_certificate_with_bytes_after_its_DER_cannot_be_read()
    {
        // The platform would read the certificate out of it, and what is recorded would not be what was returned.
        using X509Certificate2 leaf = Leaf();

        Assert.Throws<CryptographicException>(() => IssuedCertificate.Load([.. leaf.RawData, 0x00], [_pki.Issuing.RawData]));
        Assert.Throws<CryptographicException>(() => IssuedCertificate.Load(leaf.RawData, [[.. _pki.Issuing.RawData, 0x00]]));
    }

    [Fact]
    public void The_issuer_key_identifier_is_the_key_identifier_of_the_authority_key_identifier_extension()
    {
        using X509Certificate2 withKeyIdentifier = Leaf(
            authorityKeyIdentifier: X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_pki.Issuing, true, false));
        using X509Certificate2 withIssuerAndSerialOnly = Leaf(
            authorityKeyIdentifier: X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_pki.Issuing, false, true));
        using X509Certificate2 withoutExtension = Leaf();

        using var keyed = IssuedCertificate.Load(withKeyIdentifier.RawData, []);
        using var named = IssuedCertificate.Load(withIssuerAndSerialOnly.RawData, []);
        using var bare = IssuedCertificate.Load(withoutExtension.RawData, []);

        Assert.Equal(_pki.IssuingKeyIdentifier, keyed.IssuerKeyIdentifier);
        Assert.Null(named.IssuerKeyIdentifier);
        Assert.Null(bare.IssuerKeyIdentifier);
    }

    [Fact]
    public void Verifies_a_certificate_whose_names_and_key_are_what_was_asked_for()
    {
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            [IPAddress.Parse("192.0.2.10")]);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(
            Request(),
            new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test"), new(IdentifierType.Ip, "192.0.2.10") });

        Assert.Null(mismatch);
    }

    [Fact]
    public void A_certificate_for_the_CSR_s_RSA_key_verifies_whichever_encoding_of_it_either_carries()
    {
        // The CSR leaves rsaEncryption's NULL parameters out; the Certification Authority may write
        // them into the certificate. The key is the same, so the certificate is for it.
        using var key = RSA.Create(2048);
        using var other = RSA.Create(2048);
        CertificateSigningRequest request = CertificateSigningRequest.Parse(
            TestPki.SigningRequestWithoutNullParameters(key, "www.example.test"), new FakeKeyAlgorithmSupport()).Request!;
        HashSet<Identifier> identifiers = [new(IdentifierType.Dns, "www.example.test")];
        using X509Certificate2 withNull = TestPki.Issue(_pki.Issuing, new PublicKey(key), ["www.example.test"]);
        using X509Certificate2 withoutNull = TestPki.Issue(_pki.Issuing, TestPki.RsaKeyWithoutNullParameters(key), ["www.example.test"]);
        using X509Certificate2 forOther = TestPki.Issue(_pki.Issuing, new PublicKey(other), ["www.example.test"]);
        using var issuedWithNull = IssuedCertificate.Load(withNull.RawData, []);
        using var issuedWithoutNull = IssuedCertificate.Load(withoutNull.RawData, []);
        using var issuedForOther = IssuedCertificate.Load(forOther.RawData, []);

        Assert.Null(issuedWithNull.Verify(request, identifiers));
        Assert.Null(issuedWithoutNull.Verify(request, identifiers));
        Assert.Equal("its public key is not the key in the CSR", issuedForOther.Verify(request, identifiers));
    }

    [Fact]
    public void A_mismatch_against_no_Identifier_at_all_says_none()
    {
        using X509Certificate2 leaf = TestPki.Issue(_pki.Issuing, new PublicKey(_key), ["www.example.test"]);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier>());

        Assert.Equal("its subject alternative names are www.example.test but the Order is for none", mismatch);
    }

    [Fact]
    public void A_serial_number_of_twenty_octets_and_a_key_identifier_of_sixty_four_pass_verification()
    {
        // The longest of each an Issuance Record holds: the boundary is inclusive.
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            authorityKeyIdentifier: X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(Octets(64)),
            serialNumber: Octets(20));
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Null(mismatch);
        Assert.Equal(40, issued.SerialNumber.Length);
        Assert.Equal(128, issued.IssuerKeyIdentifier!.Length);
    }

    [Fact]
    public void A_serial_number_longer_than_RFC_5280_allows_fails_verification()
    {
        // RFC 5280 §4.1.2.2: a conforming CA MUST NOT issue one longer than 20 octets, and an
        // Issuance Record holds no more. Refused here, it takes the mismatch path (ADR 0014)
        // instead of failing the save of its record.
        using X509Certificate2 leaf = TestPki.Issue(_pki.Issuing, new PublicKey(_key), ["www.example.test"], serialNumber: Octets(21));
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Equal("its serial number is 21 octets long, more than the 20 RFC 5280 allows", mismatch);
    }

    [Fact]
    public void A_serial_number_of_twenty_octets_with_the_high_bit_set_is_twenty_one_octets_encoded_and_fails_verification()
    {
        // DER puts a zero octet in front of a serial number whose high bit is set, and RFC 5280
        // counts the encoded octets, which is also what the record stores.
        byte[] serialNumber = Octets(20);
        serialNumber[0] = 0x80;
        using X509Certificate2 leaf = TestPki.Issue(_pki.Issuing, new PublicKey(_key), ["www.example.test"], serialNumber: serialNumber);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Equal("its serial number is 21 octets long, more than the 20 RFC 5280 allows", mismatch);
    }

    [Fact]
    public void An_authority_key_identifier_longer_than_an_Issuance_Record_holds_fails_verification()
    {
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            authorityKeyIdentifier: X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(Octets(65)));
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Equal("its authority key identifier is 65 octets long, more than the 64 this ACME Server records", mismatch);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_CA_certificate_fails_verification_whether_or_not_its_basic_constraints_are_critical(bool critical)
    {
        // ADR 0014: no ACME client can be issued a CA certificate, whatever made the CA issue one.
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            extensions: [new X509BasicConstraintsExtension(true, false, 0, critical)]);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Equal("its basic constraints make it a CA certificate", mismatch);
    }

    [Fact]
    public void A_CA_certificate_with_a_path_length_constraint_of_zero_fails_verification()
    {
        // A path length of zero still makes a CA, one that can issue end-entity certificates.
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            extensions: [new X509BasicConstraintsExtension(true, true, 0, true)]);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Equal("its basic constraints make it a CA certificate", mismatch);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void An_end_entity_certificate_with_basic_constraints_cA_false_passes_verification(bool critical)
    {
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            extensions: [new X509BasicConstraintsExtension(false, false, 0, critical)]);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Null(mismatch);
    }

    [Fact]
    public void A_certificate_carrying_the_security_identifier_extension_passes_verification()
    {
        // Refused in a CSR, but a policy module can add it from a directory object (certification-authority.md, "Harmless").
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            extensions: [new X509Extension("1.3.6.1.4.1.311.25.2", Convert.FromHexString(SecurityIdentifierExtensionValue), false)]);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Null(mismatch);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_certificate_carrying_the_obsolete_subject_alternative_name_extension_fails_verification(bool critical)
    {
        // Its names are no Identifiers the Order proved, whatever put the extension there (#958).
        SubjectAlternativeNameBuilder legacy = new();
        legacy.AddUserPrincipalName("administrator@corp.example.test");
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            extensions: [new X509Extension("2.5.29.7", legacy.Build().RawData, critical)]);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Equal(
            "its subject alternative names include the obsolete extension 2.5.29.7 (szOID_SUBJECT_ALT_NAME), " +
            "which Windows can read names from but this ACME Server does not: only the extension 2.5.29.17 may carry them",
            mismatch);
    }

    [Fact]
    public void A_certificate_carrying_an_issuer_alternative_name_passes_verification()
    {
        // It names the issuer, not the subject, and a CA may write one of its own.
        SubjectAlternativeNameBuilder issuerNames = new();
        issuerNames.AddUri(new Uri("https://pki.example.test/"));
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            extensions: [new X509Extension("2.5.29.18", issuerNames.Build().RawData, false)]);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Null(mismatch);
    }

    [Fact]
    public void A_certificate_without_basic_constraints_passes_verification()
    {
        using X509Certificate2 leaf = Leaf();
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Null(mismatch);
        Assert.Empty(issued.Certificate.Extensions.OfType<X509BasicConstraintsExtension>());
    }

    [Fact]
    public void A_certificate_whose_basic_constraints_are_not_valid_DER_fails_verification_instead_of_throwing()
    {
        // Whether it is a CA certificate cannot be told, so it is not delivered.
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            extensions: [new X509Extension("2.5.29.19", [0x30, 0x03, 0x01, 0x01], true)]);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Equal("its basic constraints extension is not valid DER", mismatch);
    }

    /// <summary>That many octets, the first neither zero nor with its high bit set, so that DER keeps them all in a serial number.</summary>
    private static byte[] Octets(int count)
    {
        byte[] octets = new byte[count];
        Array.Fill(octets, (byte)0x5A);

        return octets;
    }

    [Fact]
    public void A_certificate_whose_subject_alternative_names_are_not_valid_DER_fails_verification_instead_of_throwing()
    {
        using X509Certificate2 leaf = TestPki.IssueWithRawNames(_pki.Issuing, new PublicKey(_key), [0x30, 0x04, 0x82, 0x0A, 0x61, 0x62]);
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Equal("its subject alternative names extension is not valid DER", mismatch);
    }

    private const string TemplateOid = "1.3.6.1.4.1.311.21.8.1000.1";

    /// <summary>A Certificate Template Information extension value: the template's OID, then whatever integers follow.</summary>
    private static byte[] TemplateInformation(string templateOid, params long[] versions)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(templateOid);

            foreach (long version in versions)
            {
                writer.WriteInteger(version);
            }
        }

        return writer.Encode();
    }

    private IssuedCertificate IssuedWithTemplateInformation(byte[] value)
    {
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing, new PublicKey(_key), ["www.example.test"], extensions: [new X509Extension("1.3.6.1.4.1.311.21.7", value, false)]);

        return IssuedCertificate.Load(leaf.RawData, []);
    }

    [Fact]
    public void States_the_Template_Revision_the_Certification_Authority_issued_from_as_its_template_information_extension_names_it()
    {
        // ADR 0012: what autoenrollment compares with the directory. The minor version is not read.
        using IssuedCertificate issued = IssuedWithTemplateInformation(TemplateInformation(TemplateOid, 100, 3));

        Assert.Equal(100, issued.TemplateRevisionOf(TemplateOid));
    }

    [Fact]
    public void States_the_largest_Template_Revision_an_Issuance_Record_holds()
    {
        using IssuedCertificate issued = IssuedWithTemplateInformation(TemplateInformation(TemplateOid, int.MaxValue));

        Assert.Equal(int.MaxValue, issued.TemplateRevisionOf(TemplateOid));
    }

    [Fact]
    public void States_no_Template_Revision_without_a_template_information_extension()
    {
        using X509Certificate2 leaf = Leaf();
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        Assert.Null(issued.TemplateRevisionOf(TemplateOid));
    }

    [Fact]
    public void States_no_Template_Revision_when_the_extension_names_another_template()
    {
        using IssuedCertificate issued = IssuedWithTemplateInformation(TemplateInformation("1.3.6.1.4.1.311.21.8.1000.2", 100));

        Assert.Null(issued.TemplateRevisionOf(TemplateOid));
    }

    [Theory]
    [InlineData(new long[0])]
    [InlineData(new long[] { -1 })]
    [InlineData(new long[] { 2147483648 })]
    [InlineData(new long[] { 4294967296 })]
    public void States_no_Template_Revision_when_the_extension_carries_no_major_version_that_fits(long[] versions)
    {
        // No major version at all, one below the range MS-WCCE gives it, and two above what the
        // Issuance Record holds. The caller then falls back to discovery's revision.
        using IssuedCertificate issued = IssuedWithTemplateInformation(TemplateInformation(TemplateOid, versions));

        Assert.Null(issued.TemplateRevisionOf(TemplateOid));
    }

    [Theory]
    [InlineData("0403010203")]
    [InlineData("3003020164")]
    public void States_no_Template_Revision_when_the_extension_is_not_valid_DER_of_its_shape(string value)
    {
        // An OCTET STRING where the SEQUENCE belongs, and a SEQUENCE starting with an INTEGER.
        using IssuedCertificate issued = IssuedWithTemplateInformation(Convert.FromHexString(value));

        Assert.Null(issued.TemplateRevisionOf(TemplateOid));
    }

    [Fact]
    public void States_no_Template_Revision_when_its_major_version_is_not_an_integer()
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(TemplateOid);
            writer.WriteBoolean(true);
        }

        using IssuedCertificate issued = IssuedWithTemplateInformation(writer.Encode());

        Assert.Null(issued.TemplateRevisionOf(TemplateOid));
    }

    [Fact]
    public void A_certificate_whose_subject_alternative_names_have_bytes_after_them_fails_verification()
    {
        // The Order's one name, then an empty OCTET STRING after the GeneralNames SEQUENCE (ADR 0014).
        using X509Certificate2 leaf = TestPki.IssueWithRawNames(
            _pki.Issuing, new PublicKey(_key), Convert.FromBase64String("MBKCEHd3dy5leGFtcGxlLnRlc3QEAA=="));
        using var issued = IssuedCertificate.Load(leaf.RawData, []);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Equal("its subject alternative names extension is not valid DER", mismatch);
    }

    /// <summary>
    /// Authority key identifier values that are not the SEQUENCE RFC 5280 §4.2.1.1 defines: an
    /// OCTET STRING in its place, a SEQUENCE cut off inside its keyIdentifier, and a valid one with
    /// two bytes after it.
    /// </summary>
    public static TheoryData<string> MalformedAuthorityKeyIdentifiers => new()
    {
        "040100",
        "3005800301",
        "30038001AB0000",
    };

    private X509Certificate2 LeafWithRawAuthorityKeyIdentifier(string value) =>
        TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test"],
            extensions: [new X509Extension("2.5.29.35", Convert.FromHexString(value), false)]);

    [Theory]
    [MemberData(nameof(MalformedAuthorityKeyIdentifiers))]
    public void The_issuer_key_identifier_of_a_certificate_whose_authority_key_identifier_is_not_valid_DER_is_none_instead_of_throwing(string value)
    {
        // Revocation reads it from whatever certificate a client presents, before it knows whether
        // this ACME Server issued it, to name it in the refusal's Audit Event.
        using X509Certificate2 certificate = LeafWithRawAuthorityKeyIdentifier(value);

        Assert.Null(IssuedCertificate.IssuerKeyIdentifierOf(certificate));
    }

    [Theory]
    [MemberData(nameof(MalformedAuthorityKeyIdentifiers))]
    public void A_certificate_whose_authority_key_identifier_is_not_valid_DER_is_loaded_and_fails_verification_instead_of_throwing(string value)
    {
        // The certificate exists at the CA whatever its encoding; only the mismatch path revokes it
        // (ADR 0014), so loading it must not throw before verification can say what is wrong.
        using X509Certificate2 leaf = LeafWithRawAuthorityKeyIdentifier(value);
        using var issued = IssuedCertificate.Load(leaf.RawData, [_pki.Issuing.RawData, _pki.Root.RawData]);

        string? mismatch = issued.Verify(Request(), new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test") });

        Assert.Equal("its authority key identifier extension is not valid DER", mismatch);
    }

    [Fact]
    public void A_chain_certificate_whose_subject_key_identifier_is_not_valid_DER_does_not_hide_the_issuer_beside_it()
    {
        // A second certificate under the issuing CA's name — a renewal, say — whose subject key
        // identifier is a SEQUENCE where an OCTET STRING belongs. Which key it holds cannot be
        // told, so it is not the issuer; the readable one next to it still is.
        using var twinKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest twinRequest = new(_pki.Issuing.SubjectName, twinKey, HashAlgorithmName.SHA256);
        twinRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        twinRequest.CertificateExtensions.Add(new X509Extension("2.5.29.14", [0x30, 0x00], false));
        using X509Certificate2 twin = twinRequest.Create(
            _pki.Root, new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero), new DateTimeOffset(2036, 3, 1, 12, 0, 0, TimeSpan.Zero), [0x05]);
        using X509Certificate2 leaf = Leaf(
            authorityKeyIdentifier: X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_pki.Issuing, true, false));

        using var issued = IssuedCertificate.Load(leaf.RawData, [twin.RawData, _pki.Issuing.RawData, _pki.Root.RawData]);

        Assert.Equal(Pem(leaf) + "\n" + Pem(_pki.Issuing) + "\n", issued.PemChain);
    }

    private const string CommonNameOid = "2.5.4.3";

    private static readonly HashSet<Identifier> s_dnsNameAndAddress =
        [new(IdentifierType.Dns, "www.example.test"), new(IdentifierType.Ip, "2001:db8::10")];

    /// <summary>The certificate issued for the CSR's key and the names in <see cref="s_dnsNameAndAddress"/>, under the subject given.</summary>
    private IssuedCertificate IssuedWithSubject(X500DistinguishedName subject, string dnsName = "www.example.test")
    {
        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing, new PublicKey(_key), [dnsName], [IPAddress.Parse("2001:db8::10")], subject: subject);

        return IssuedCertificate.Load(leaf.RawData, []);
    }

    /// <summary>A subject built component by component, so that it can hold what the platform will not write.</summary>
    private static X500DistinguishedName Subject(Action<AsnWriter> components)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            components(writer);
        }

        return new X500DistinguishedName(writer.Encode());
    }

    private static void Component(AsnWriter writer, string oid, string value)
    {
        using (writer.PushSetOf())
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            writer.WriteCharacterString(UniversalTagNumber.UTF8String, value);
        }
    }

    [Theory]
    [InlineData("CN=www.example.test")]
    [InlineData("CN=WWW.Example.TEST")]
    [InlineData("CN=2001:db8::10")]
    [InlineData("CN=2001:0DB8:0:0:0:0:0:10")]
    [InlineData("O=Contoso, OU=Web, CN=www.example.test")]
    [InlineData("O=Contoso")]
    [InlineData("")]
    public void A_certificate_whose_common_name_is_one_of_the_Identifiers_or_absent_passes_verification(string subject)
    {
        // A DNS name compares without regard to case, an IP address in its canonical text form.
        using IssuedCertificate issued = IssuedWithSubject(new X500DistinguishedName(subject));

        string? mismatch = issued.Verify(Request(), s_dnsNameAndAddress);

        Assert.Null(mismatch);
    }

    [Fact]
    public void A_certificate_whose_common_name_is_of_zero_length_passes_verification_as_if_it_had_none()
    {
        using IssuedCertificate issued = IssuedWithSubject(Subject(writer => Component(writer, CommonNameOid, string.Empty)));

        string? mismatch = issued.Verify(Request(), s_dnsNameAndAddress);

        Assert.Null(mismatch);
    }

    [Theory]
    [InlineData("other.example.test")]
    [InlineData("Administrator")]
    [InlineData("192.0.2.10")]
    [InlineData("*.example.test")]
    [InlineData(" ")]
    public void A_certificate_whose_common_name_is_none_of_the_Identifiers_fails_verification(string commonName)
    {
        // The CSR's common name was checked before submission; a policy module, or a template that
        // builds the subject from the directory, can still write another one into the certificate,
        // and nothing proved it.
        using IssuedCertificate issued = IssuedWithSubject(Subject(writer =>
        {
            Component(writer, "2.5.4.10", "Contoso");
            Component(writer, CommonNameOid, commonName);
        }));

        string? mismatch = issued.Verify(Request(), s_dnsNameAndAddress);

        Assert.Equal($"its common name '{commonName}' is not among the Order's Identifiers", mismatch);
    }

    [Fact]
    public void A_wildcard_common_name_passes_verification_only_for_the_identical_wildcard_Identifier()
    {
        HashSet<Identifier> wildcard = [new(IdentifierType.Dns, "*.example.test"), new(IdentifierType.Ip, "2001:db8::10")];
        using IssuedCertificate sameWildcard = IssuedWithSubject(new X500DistinguishedName("CN=*.example.test"), "*.example.test");
        using IssuedCertificate nameUnderIt = IssuedWithSubject(new X500DistinguishedName("CN=www.example.test"), "*.example.test");

        Assert.Null(sameWildcard.Verify(Request(), wildcard));
        Assert.Equal("its common name 'www.example.test' is not among the Order's Identifiers", nameUnderIt.Verify(Request(), wildcard));
    }

    [Theory]
    [InlineData("CN=www.example.test, CN=2001:db8::10")]
    [InlineData("CN=www.example.test, CN=www.example.test")]
    [InlineData("CN=www.example.test, O=Contoso, CN=www.example.test")]
    public void A_certificate_with_several_common_names_fails_verification_even_when_each_is_an_Identifier(string subject)
    {
        using IssuedCertificate issued = IssuedWithSubject(new X500DistinguishedName(subject));

        string? mismatch = issued.Verify(Request(), s_dnsNameAndAddress);

        Assert.Equal("its subject has more than one common name", mismatch);
    }

    [Theory]
    [InlineData("CN=www.example.test, CN=other.example.test")]
    [InlineData("CN=other.example.test, CN=www.example.test")]
    public void Of_several_common_names_the_one_that_is_no_Identifier_is_named_wherever_it_stands(string subject)
    {
        using IssuedCertificate issued = IssuedWithSubject(new X500DistinguishedName(subject));

        string? mismatch = issued.Verify(Request(), s_dnsNameAndAddress);

        Assert.Equal("its common name 'other.example.test' is not among the Order's Identifiers", mismatch);
    }

    [Fact]
    public void A_certificate_with_an_empty_common_name_beside_another_fails_verification()
    {
        // Both are common name attributes, whatever one of them holds.
        using IssuedCertificate issued = IssuedWithSubject(Subject(writer =>
        {
            Component(writer, CommonNameOid, string.Empty);
            Component(writer, CommonNameOid, "www.example.test");
        }));

        string? mismatch = issued.Verify(Request(), s_dnsNameAndAddress);

        Assert.Equal("its subject has more than one common name", mismatch);
    }

    [Fact]
    public void A_certificate_whose_common_name_is_not_a_string_fails_verification()
    {
        X500DistinguishedName subject = Subject(writer =>
        {
            using (writer.PushSetOf())
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(CommonNameOid);
                writer.WriteOctetString("www.example.test"u8);
            }
        });
        using IssuedCertificate issued = IssuedWithSubject(subject);

        string? mismatch = issued.Verify(Request(), s_dnsNameAndAddress);

        Assert.Equal("its common name is not a string", mismatch);
    }

    [Fact]
    public void A_certificate_with_a_multi_valued_subject_component_fails_verification()
    {
        // The platform reads no attribute out of such a component, so whether it holds a common
        // name, and which, cannot be told.
        using IssuedCertificate issued = IssuedWithSubject(new X500DistinguishedName("O=Contoso + CN=other.example.test"));

        string? mismatch = issued.Verify(Request(), s_dnsNameAndAddress);

        Assert.Equal("its subject has a multi-valued component, whose common name cannot be read", mismatch);
    }

    [Fact]
    public void A_certificate_whose_subject_cannot_be_decoded_fails_verification_instead_of_throwing()
    {
        // PrintableString "Con|oso": '|' is outside PrintableString's alphabet.
        X500DistinguishedName subject = Subject(writer =>
        {
            using (writer.PushSetOf())
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("2.5.4.10");
                writer.WriteEncodedValue([0x13, 0x07, .. "Con|oso"u8]);
            }
        });
        using IssuedCertificate issued = IssuedWithSubject(subject);

        string? mismatch = issued.Verify(Request(), s_dnsNameAndAddress);

        Assert.Equal("its subject is not a well-formed distinguished name", mismatch);
    }

    [Fact]
    public void The_subject_alternative_names_are_verified_before_the_common_name()
    {
        using IssuedCertificate issued = IssuedWithSubject(new X500DistinguishedName("CN=evil.example.test"), "evil.example.test");

        string? mismatch = issued.Verify(Request(), s_dnsNameAndAddress);

        Assert.Equal("its subject alternative names are 2001:db8::10, evil.example.test but the Order is for 2001:db8::10, www.example.test", mismatch);
    }
}
