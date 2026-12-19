using System.Text.Json;
using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Domain.Tests.Accounts;

/// <summary>
/// Accounts are found by their key's thumbprint, so a key that was an Account yesterday has to
/// produce the same thumbprint and the same stored form today, through every path that reads a
/// key: a JWK a client sent as an Account key, a JWK that signs a revocation, and the stored
/// canonical JWK. The values are published examples with thumbprints computed outside this suite;
/// the ML-DSA ones are RFC 9964's, whose example <c>kid</c> is the thumbprint.
/// </summary>
public sealed class AccountKeyThumbprintPinTests
{
    // RFC 7638 §3.1: the RSA key and the thumbprint the RFC prints for it.
    private const string RsaCanonicalJwk =
        """{"e":"AQAB","kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}""";

    private const string RsaThumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    // RFC 7517 Appendix A.1: the P-256 public key, with the SHA-256 of this canonical form
    // (RFC 7638 §3.2 members, lexicographic order, no whitespace) computed outside this suite.
    private const string EcCanonicalJwk =
        """{"crv":"P-256","kty":"EC","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}""";

    private const string EcThumbprint = "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s";

    // The same keys as a client may send them: members in another order, with optional members
    // RFC 7638 leaves out of the thumbprint.
    private const string RsaAsSent =
        """{"kid":"2011-04-29","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","alg":"RS256","e":"AQAB","kty":"RSA"}""";

    private const string EcAsSent =
        """{"use":"enc","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","kid":"1","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","kty":"EC","crv":"P-256"}""";

    public static TheoryData<string, string, string, JwsAlgorithm> Keys => new()
    {
        { RsaAsSent, RsaCanonicalJwk, RsaThumbprint, JwsAlgorithm.RS256 },
        { EcAsSent, EcCanonicalJwk, EcThumbprint, JwsAlgorithm.ES256 },
        { Rfc9964Examples.Jwk("ML-DSA-44"), Rfc9964Examples.CanonicalJwk("ML-DSA-44"), Rfc9964Examples.ByAlgorithm["ML-DSA-44"].Thumbprint, JwsAlgorithm.MlDsa44 },
        { Rfc9964Examples.Jwk("ML-DSA-65"), Rfc9964Examples.CanonicalJwk("ML-DSA-65"), Rfc9964Examples.ByAlgorithm["ML-DSA-65"].Thumbprint, JwsAlgorithm.MlDsa65 },
        { Rfc9964Examples.Jwk("ML-DSA-87"), Rfc9964Examples.CanonicalJwk("ML-DSA-87"), Rfc9964Examples.ByAlgorithm["ML-DSA-87"].Thumbprint, JwsAlgorithm.MlDsa87 },
    };

    public static TheoryData<string, string, JwsAlgorithm> StoredKeys => new()
    {
        { RsaCanonicalJwk, RsaThumbprint, JwsAlgorithm.RS256 },
        { EcCanonicalJwk, EcThumbprint, JwsAlgorithm.ES256 },
        { Rfc9964Examples.CanonicalJwk("ML-DSA-44"), Rfc9964Examples.ByAlgorithm["ML-DSA-44"].Thumbprint, JwsAlgorithm.MlDsa44 },
        { Rfc9964Examples.CanonicalJwk("ML-DSA-65"), Rfc9964Examples.ByAlgorithm["ML-DSA-65"].Thumbprint, JwsAlgorithm.MlDsa65 },
        { Rfc9964Examples.CanonicalJwk("ML-DSA-87"), Rfc9964Examples.ByAlgorithm["ML-DSA-87"].Thumbprint, JwsAlgorithm.MlDsa87 },
    };

    [Theory]
    [MemberData(nameof(Keys))]
    public void An_Account_key_keeps_its_published_thumbprint_and_canonical_form(
        string sent,
        string canonicalJwk,
        string thumbprint,
        JwsAlgorithm algorithm)
    {
        using var document = JsonDocument.Parse(sent);

        AccountKeyParseResult parsed = AccountKey.Parse(document.RootElement);

        Assert.True(parsed.IsValid, parsed.Failure);
        Assert.Equal(canonicalJwk, parsed.Key.CanonicalJwk);
        Assert.Equal(thumbprint, parsed.Key.Thumbprint);
        Assert.Equal(algorithm, parsed.Key.Algorithm);
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void A_key_that_signs_a_revocation_has_the_same_thumbprint_as_the_Account_key(
        string sent,
        string canonicalJwk,
        string thumbprint,
        JwsAlgorithm algorithm)
    {
        using var document = JsonDocument.Parse(sent);

        AccountKeyParseResult parsed = AccountKey.ParseCertificateKey(document.RootElement);

        Assert.True(parsed.IsValid, parsed.Failure);
        Assert.Equal(canonicalJwk, parsed.Key.CanonicalJwk);
        Assert.Equal(thumbprint, parsed.Key.Thumbprint);
        Assert.Equal(algorithm, parsed.Key.Algorithm);
    }

    [Theory]
    [MemberData(nameof(StoredKeys))]
    public void A_stored_key_reads_back_to_the_same_thumbprint_and_canonical_form(
        string canonicalJwk,
        string thumbprint,
        JwsAlgorithm algorithm)
    {
        var stored = AccountKey.FromCanonicalJwk(canonicalJwk);

        Assert.Equal(canonicalJwk, stored.CanonicalJwk);
        Assert.Equal(thumbprint, stored.Thumbprint);
        Assert.Equal(algorithm, stored.Algorithm);
    }
}
