using System.Buffers.Text;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Domain.Tests.Accounts;

/// <summary>
/// An ML-DSA Account key as an <c>AKP</c> JWK (RFC 9964): read, thumbprinted and verified against
/// the RFC's own examples, bound to the one algorithm its <c>alg</c> member states, and refused
/// with the defect named when it cannot be a key. Reading asks nothing of the platform; the tests
/// that verify or generate a signature skip on a host whose CNG has no post-quantum support,
/// which the CI runner is required to have (<see cref="Issuance.PostQuantumHostTests"/>).
/// </summary>
public sealed class AkpAccountKeyTests
{
    private const string NoPostQuantum = "This host's CNG has no post-quantum support.";

    public static TheoryData<string, JwsAlgorithm, int> ParameterSets => new()
    {
        { "ML-DSA-44", JwsAlgorithm.MlDsa44, 1312 },
        { "ML-DSA-65", JwsAlgorithm.MlDsa65, 1952 },
        { "ML-DSA-87", JwsAlgorithm.MlDsa87, 2592 },
    };

    public static TheoryData<string> Algorithms => ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

    public static TheoryData<string, int> PublicKeyLengths => new()
    {
        { "ML-DSA-44", 1312 },
        { "ML-DSA-65", 1952 },
        { "ML-DSA-87", 2592 },
    };

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Reads_the_RFC_9964_example_to_the_thumbprint_the_RFC_prints_and_binds_it_to_its_algorithm(string algorithm, JwsAlgorithm bound, int publicKeyLength)
    {
        AccountKeyParseResult parsed = Parse(Rfc9964Examples.Jwk(algorithm));

        Assert.True(parsed.IsValid, parsed.Failure);
        Assert.Equal(Rfc9964Examples.CanonicalJwk(algorithm), parsed.Key.CanonicalJwk);
        Assert.Equal(Rfc9964Examples.ByAlgorithm[algorithm].Thumbprint, parsed.Key.Thumbprint);
        Assert.Equal(bound, parsed.Key.Algorithm);
        Assert.Equal(publicKeyLength, Base64Url.DecodeFromChars(Rfc9964Examples.ByAlgorithm[algorithm].Pub).Length);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void The_canonical_form_is_alg_kty_pub_whatever_order_and_extra_members_the_client_sent(string algorithm)
    {
        string pub = Rfc9964Examples.ByAlgorithm[algorithm].Pub;

        AccountKeyParseResult parsed = Parse(
            $$"""{"pub":"{{pub}}","use":"sig","kty":"AKP","key_ops":["verify"],"alg":"{{algorithm}}"}""");

        Assert.True(parsed.IsValid, parsed.Failure);
        Assert.Equal($$"""{"alg":"{{algorithm}}","kty":"AKP","pub":"{{pub}}"}""", parsed.Key.CanonicalJwk);
        Assert.Equal(Rfc9964Examples.ByAlgorithm[algorithm].Thumbprint, parsed.Key.Thumbprint);
    }

    [Fact]
    public void The_same_public_key_octets_under_another_parameter_set_are_not_the_same_key()
    {
        // RFC 9964 §6 puts 'alg' into the thumbprint. The ML-DSA-44 example's octets are no
        // ML-DSA-65 key at all, so the length check refuses them; the thumbprint differs anyway.
        string pub = Rfc9964Examples.ByAlgorithm["ML-DSA-44"].Pub;

        AccountKeyParseResult parsed = Parse($$"""{"kty":"AKP","alg":"ML-DSA-65","pub":"{{pub}}"}""");

        Assert.False(parsed.IsValid);
        Assert.Equal("The 'pub' of an ML-DSA-65 key is 1952 octets, not 1312.", parsed.Failure);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void A_key_that_signs_a_revocation_and_a_stored_key_read_to_the_same_thumbprint(string algorithm)
    {
        AccountKeyParseResult certificateKey = ParseCertificateKey(Rfc9964Examples.Jwk(algorithm));
        var stored = AccountKey.FromCanonicalJwk(Rfc9964Examples.CanonicalJwk(algorithm));

        Assert.True(certificateKey.IsValid, certificateKey.Failure);
        Assert.Equal(Rfc9964Examples.ByAlgorithm[algorithm].Thumbprint, certificateKey.Key.Thumbprint);
        Assert.Equal(Rfc9964Examples.ByAlgorithm[algorithm].Thumbprint, stored.Thumbprint);
        Assert.Equal(Rfc9964Examples.CanonicalJwk(algorithm), stored.CanonicalJwk);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Verifies_the_RFC_9964_example_signature_and_refuses_it_tampered(string algorithm)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        AccountKey key = Key(Rfc9964Examples.Jwk(algorithm));
        string[] parts = Rfc9964Examples.ByAlgorithm[algorithm].CompactJws.Split('.');
        byte[] signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        byte[] signature = Base64Url.DecodeFromChars(parts[2]);
        byte[] tamperedSignature = [.. signature];
        tamperedSignature[10] ^= 0x01;
        byte[] tamperedInput = [.. signingInput];
        tamperedInput[^1] ^= 0x01;

        Assert.True(key.Verify(signingInput, signature));
        Assert.False(key.Verify(signingInput, tamperedSignature));
        Assert.False(key.Verify(tamperedInput, signature));
        Assert.False(key.Verify(signingInput, signature.AsSpan(..^1)));
        Assert.False(key.Verify(signingInput, []));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Verifies_pure_ML_DSA_with_an_empty_context_only(string algorithm)
    {
        // RFC 9964 §5: the context is the empty string; a signature over another context is not
        // one the JOSE algorithm defines.
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        using var signer = MLDsa.GenerateKey(PlatformAlgorithm(algorithm));
        AccountKey key = Key(JwkOf(signer, algorithm));
        byte[] input = Encoding.ASCII.GetBytes("protected.payload");

        Assert.True(key.Verify(input, signer.SignData(input)));
        Assert.False(key.Verify(input, signer.SignData(input, "acme"u8.ToArray())));
    }

    [Fact]
    public void Writes_the_SubjectPublicKeyInfo_a_CSR_for_the_same_key_carries_and_is_the_key_in_it()
    {
        // The fixture CSR was made by the platform; reading its key needs no post-quantum support.
        byte[] fixture = Issuance.MlDsaFixture.SubjectPublicKeyInfo;
        AccountKey key = Key(WithPub("ML-DSA-65", fixture[^1952..]));

        Assert.Equal(fixture, key.ExportSubjectPublicKeyInfo());
        Assert.True(key.IsKeyOf(PublicKey.CreateFromSubjectPublicKeyInfo(fixture, out _)));
    }

    [Theory]
    [InlineData("ML-DSA-44", "2.16.840.1.101.3.4.3.17")]
    [InlineData("ML-DSA-65", "2.16.840.1.101.3.4.3.18")]
    [InlineData("ML-DSA-87", "2.16.840.1.101.3.4.3.19")]
    public void Writes_each_parameter_set_s_object_identifier_with_no_parameters_and_the_key_as_it_is(string algorithm, string oid)
    {
        // RFC 9881 §4: the AlgorithmIdentifier of an ML-DSA key has its parameters absent.
        byte[] spki = Key(Rfc9964Examples.Jwk(algorithm)).ExportSubjectPublicKeyInfo();

        AsnReader outer = new AsnReader(spki, AsnEncodingRules.DER).ReadSequence();
        AsnReader identifier = outer.ReadSequence();
        Assert.Equal(oid, identifier.ReadObjectIdentifier());
        Assert.False(identifier.HasData);
        Assert.Equal(Base64Url.DecodeFromChars(Rfc9964Examples.ByAlgorithm[algorithm].Pub), outer.ReadBitString(out int unusedBits));
        Assert.Equal(0, unusedBits);
        Assert.False(outer.HasData);
    }

    [Fact]
    public void Is_not_the_key_of_a_certificate_for_another_key()
    {
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=www.example.test", other, HashAlgorithmName.SHA256);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        Assert.False(Key(Rfc9964Examples.Jwk("ML-DSA-65")).IsKeyOf(certificate.PublicKey));
    }

    [Theory]
    [InlineData("""{"kty":"AKP"}""", "An AKP JWK needs an 'alg' member naming its algorithm (RFC 9964 §3).")]
    [InlineData("""{"kty":"AKP","alg":5,"pub":"AQAB"}""", "An AKP JWK needs an 'alg' member naming its algorithm (RFC 9964 §3).")]
    [InlineData("""{"kty":"AKP","alg":"ML-DSA-128","pub":"AQAB"}""", "Algorithm 'ML-DSA-128' is not supported for an AKP key; use ML-DSA-44, ML-DSA-65 or ML-DSA-87.")]
    [InlineData("""{"kty":"AKP","alg":"ml-dsa-65","pub":"AQAB"}""", "Algorithm 'ml-dsa-65' is not supported for an AKP key; use ML-DSA-44, ML-DSA-65 or ML-DSA-87.")]
    [InlineData("""{"kty":"AKP","alg":"HashML-DSA-65","pub":"AQAB"}""", "Algorithm 'HashML-DSA-65' is not supported for an AKP key; use ML-DSA-44, ML-DSA-65 or ML-DSA-87.")]
    [InlineData("""{"kty":"AKP","alg":"ES256","pub":"AQAB"}""", "Algorithm 'ES256' is not supported for an AKP key; use ML-DSA-44, ML-DSA-65 or ML-DSA-87.")]
    [InlineData("""{"kty":"AKP","alg":"ML-DSA-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX","pub":"AQAB"}""", "Algorithm 'ML-DSA-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX...' is not supported for an AKP key; use ML-DSA-44, ML-DSA-65 or ML-DSA-87.")]
    [InlineData("""{"kty":"AKP","alg":"ML-DSA-65"}""", "An AKP JWK needs a base64url 'pub' member.")]
    [InlineData("""{"kty":"AKP","alg":"ML-DSA-65","pub":""}""", "An AKP JWK needs a base64url 'pub' member.")]
    [InlineData("""{"kty":"AKP","alg":"ML-DSA-65","pub":"AQAB="}""", "An AKP JWK needs a base64url 'pub' member.")]
    [InlineData("""{"kty":"AKP","alg":"ML-DSA-65","pub":"AQAB"}""", "The 'pub' of an ML-DSA-65 key is 1952 octets, not 3.")]
    public void Refuses_an_AKP_JWK_that_cannot_be_a_key_naming_the_defect(string jwk, string failure)
    {
        AccountKeyParseResult result = Parse(jwk);
        AccountKeyParseResult certificateKey = ParseCertificateKey(jwk);

        Assert.False(result.IsValid);
        Assert.Equal(failure, result.Failure);
        Assert.False(result.DisclosesPrivateKey);
        Assert.Equal(failure, certificateKey.Failure);
    }

    [Theory]
    [MemberData(nameof(PublicKeyLengths))]
    public void Refuses_a_pub_one_octet_short_or_long_of_its_parameter_set(string algorithm, int publicKeyLength)
    {
        byte[] pub = Base64Url.DecodeFromChars(Rfc9964Examples.ByAlgorithm[algorithm].Pub);

        AccountKeyParseResult shorter = Parse(WithPub(algorithm, pub[..^1]));
        AccountKeyParseResult longer = Parse(WithPub(algorithm, [.. pub, 0x00]));

        Assert.Equal($"The 'pub' of an {algorithm} key is {publicKeyLength} octets, not {publicKeyLength - 1}.", shorter.Failure);
        Assert.Equal($"The 'pub' of an {algorithm} key is {publicKeyLength} octets, not {publicKeyLength + 1}.", longer.Failure);
    }

    [Fact]
    public void An_Account_key_whose_AKP_JWK_carries_its_seed_is_refused_as_disclosed()
    {
        JsonObject jwk = JsonNode.Parse(Rfc9964Examples.Jwk("ML-DSA-44"))!.AsObject();
        jwk["priv"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        AccountKeyParseResult result = Parse(jwk.ToJsonString());

        Assert.False(result.IsValid);
        Assert.True(result.DisclosesPrivateKey);
        Assert.Equal(
            "The JWK carries the private key member 'priv'; send the public key alone, and generate a new key, since this one has been disclosed.",
            result.Failure);
    }

    [Fact]
    public void An_AKP_JWK_whose_priv_is_null_or_that_carries_another_key_type_s_private_member_is_accepted()
    {
        // RFC 7517 §4: 'd' is no member of an AKP key, so it discloses nothing about this one.
        JsonObject nullSeed = JsonNode.Parse(Rfc9964Examples.Jwk("ML-DSA-44"))!.AsObject();
        nullSeed["priv"] = null;
        JsonObject withD = JsonNode.Parse(Rfc9964Examples.Jwk("ML-DSA-44"))!.AsObject();
        withD["d"] = "AQAB";

        Assert.True(Parse(nullSeed.ToJsonString()).IsValid);
        Assert.True(Parse(withD.ToJsonString()).IsValid);
    }

    [Fact]
    public void A_certificate_key_whose_AKP_JWK_carries_its_seed_still_revokes()
    {
        JsonObject jwk = JsonNode.Parse(Rfc9964Examples.Jwk("ML-DSA-44"))!.AsObject();
        jwk["priv"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        AccountKeyParseResult result = ParseCertificateKey(jwk.ToJsonString());

        Assert.True(result.IsValid, result.Failure);
    }

    /// <summary>The platform's parameter set for an <c>alg</c> name, as the test spells it.</summary>
    internal static MLDsaAlgorithm PlatformAlgorithm(string algorithm) => algorithm switch
    {
        "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
        "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
        _ => MLDsaAlgorithm.MLDsa87,
    };

    /// <summary>The <c>AKP</c> JWK of a key the test holds, written here rather than by the code under test.</summary>
    internal static string JwkOf(MLDsa key, string algorithm) =>
        $$"""{"kty":"AKP","alg":"{{algorithm}}","pub":"{{Base64Url.EncodeToString(key.ExportMLDsaPublicKey())}}"}""";

    /// <summary>The SubjectPublicKeyInfo of an ML-DSA public key (RFC 9881 §4), written here rather than by the code under test.</summary>
    internal static byte[] SubjectPublicKeyInfoOf(string algorithm, byte[] publicKey)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier(algorithm switch
        {
            "ML-DSA-44" => "2.16.840.1.101.3.4.3.17",
            "ML-DSA-65" => "2.16.840.1.101.3.4.3.18",
            _ => "2.16.840.1.101.3.4.3.19",
        });
        writer.PopSequence();
        writer.WriteBitString(publicKey);
        writer.PopSequence();

        return writer.Encode();
    }

    private static string WithPub(string algorithm, byte[] pub) =>
        $$"""{"kty":"AKP","alg":"{{algorithm}}","pub":"{{Base64Url.EncodeToString(pub)}}"}""";

    private static AccountKey Key(string jwk)
    {
        AccountKeyParseResult parsed = Parse(jwk);
        Assert.True(parsed.IsValid, parsed.Failure);

        return parsed.Key;
    }

    private static AccountKeyParseResult Parse(string jwk)
    {
        using var document = JsonDocument.Parse(jwk);

        return AccountKey.Parse(document.RootElement);
    }

    private static AccountKeyParseResult ParseCertificateKey(string jwk)
    {
        using var document = JsonDocument.Parse(jwk);

        return AccountKey.ParseCertificateKey(document.RootElement);
    }
}
