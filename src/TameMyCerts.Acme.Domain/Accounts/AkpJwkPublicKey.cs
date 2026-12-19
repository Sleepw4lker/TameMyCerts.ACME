using System.Buffers.Text;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text.Json;

namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// An <c>AKP</c> JWK (RFC 9964 §3) for one of the ML-DSA parameter sets, which signs with the one
/// algorithm its <c>alg</c> member names.
/// </summary>
/// <remarks>
/// <para>
/// Unlike an RSA or EC JWK, an <c>AKP</c> JWK states its algorithm, and RFC 9964 makes that
/// <c>alg</c> member required and part of the RFC 7638 thumbprint (§6): the same public key octets
/// under another parameter set are another key. The canonical form is therefore <c>alg</c>,
/// <c>kty</c>, <c>pub</c>, in that order.
/// </para>
/// <para>
/// <c>pub</c> is the FIPS 204 public key encoding, a byte string of a fixed length per parameter
/// set; every octet string of that length decodes to a public key, so its length is the whole of
/// its validation. Reading a key asks nothing of the platform: only verifying a signature does,
/// and the request reader refuses an algorithm the host cannot verify before it gets that far.
/// So a stored ML-DSA Account key reads back on any host.
/// </para>
/// </remarks>
internal sealed class AkpJwkPublicKey : JwkPublicKey
{
    /// <summary>The private member of an <c>AKP</c> JWK, the ML-DSA seed (RFC 9964 §3, §4).</summary>
    private static readonly string[] s_akpPrivateMembers = ["priv"];

    /// <summary>Each ML-DSA parameter set by its <c>alg</c> name, compared exactly: the algorithm, the platform's parameter set, the public key length and the object identifier of a SubjectPublicKeyInfo (RFC 9881).</summary>
    private static readonly Dictionary<string, (JwsAlgorithm Algorithm, MLDsaAlgorithm Platform, int PublicKeyLength, string Oid)> s_parameterSets =
        new(StringComparer.Ordinal)
        {
            ["ML-DSA-44"] = (JwsAlgorithm.MlDsa44, MLDsaAlgorithm.MLDsa44, 1312, "2.16.840.1.101.3.4.3.17"),
            ["ML-DSA-65"] = (JwsAlgorithm.MlDsa65, MLDsaAlgorithm.MLDsa65, 1952, "2.16.840.1.101.3.4.3.18"),
            ["ML-DSA-87"] = (JwsAlgorithm.MlDsa87, MLDsaAlgorithm.MLDsa87, 2592, "2.16.840.1.101.3.4.3.19"),
        };

    private readonly MLDsaAlgorithm _platform;
    private readonly string _oid;
    private readonly byte[] _publicKey;

    private AkpJwkPublicKey(JwsAlgorithm algorithm, MLDsaAlgorithm platform, string oid, byte[] publicKey, string canonicalJwk)
    {
        Algorithm = algorithm;
        _platform = platform;
        _oid = oid;
        _publicKey = publicKey;
        CanonicalJwk = canonicalJwk;
    }

    /// <inheritdoc/>
    public override JwsAlgorithm Algorithm { get; }

    /// <inheritdoc/>
    public override string CanonicalJwk { get; }

    /// <inheritdoc/>
    public override IReadOnlyList<string> PrivateMembers => s_akpPrivateMembers;

    /// <summary>Reads an <c>AKP</c> JWK. What it is read for sets no floor: a parameter set is accepted or it is not.</summary>
    /// <returns>The key, or a failure worded for the client's <c>badPublicKey</c> problem document.</returns>
    public static AccountKeyParseResult Read(JsonElement jwk)
    {
        if (!AccountKey.TryGetString(jwk, "alg", out string algorithmName))
        {
            return AccountKeyParseResult.Invalid("An AKP JWK needs an 'alg' member naming its algorithm (RFC 9964 §3).");
        }

        if (!s_parameterSets.TryGetValue(algorithmName, out (JwsAlgorithm Algorithm, MLDsaAlgorithm Platform, int PublicKeyLength, string Oid) parameterSet))
        {
            return AccountKeyParseResult.Invalid(
                $"Algorithm '{ProblemDetail.Echo(algorithmName)}' is not supported for an AKP key; use ML-DSA-44, ML-DSA-65 or ML-DSA-87.");
        }

        if (!AccountKey.TryGetBase64Url(jwk, "pub", out byte[] publicKey))
        {
            return AccountKeyParseResult.Invalid("An AKP JWK needs a base64url 'pub' member.");
        }

        if (publicKey.Length != parameterSet.PublicKeyLength)
        {
            return AccountKeyParseResult.Invalid(
                $"The 'pub' of an {algorithmName} key is {parameterSet.PublicKeyLength} octets, not {publicKey.Length}.");
        }

        string canonical = $$"""{"alg":"{{algorithmName}}","kty":"AKP","pub":"{{Base64Url.EncodeToString(publicKey)}}"}""";

        return AccountKeyParseResult.Valid(new AccountKey(
            new AkpJwkPublicKey(parameterSet.Algorithm, parameterSet.Platform, parameterSet.Oid, publicKey, canonical)));
    }

    /// <summary>Verifies a pure ML-DSA signature with an empty context, the only form RFC 9964 §5 defines.</summary>
    public override bool Verify(ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature)
    {
        using var key = MLDsa.ImportMLDsaPublicKey(_platform, _publicKey);

        return key.VerifyData(signingInput, signature);
    }

    /// <summary>The key as a DER SubjectPublicKeyInfo (RFC 9881 §4), written here so that comparing it with a certificate's key asks nothing of the platform.</summary>
    public override byte[] ExportSubjectPublicKeyInfo()
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(_oid);
            }

            writer.WriteBitString(_publicKey);
        }

        return writer.Encode();
    }
}
