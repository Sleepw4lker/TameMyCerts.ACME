using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// The private key an ACME client holds, able to sign the way each client library does. Signing
/// here is independent of the ACME Server's verification: it uses the platform's own primitives
/// directly, so a test proves the wire format rather than a shared mistake.
/// </summary>
public sealed class AcmeSigningKey : IDisposable
{
    private readonly IDisposable _key;
    private readonly HashAlgorithmName _hash;

    private AcmeSigningKey(IDisposable key, HashAlgorithmName hash, string algorithm, string jwk, string canonicalJwk)
    {
        _key = key;
        _hash = hash;
        Algorithm = algorithm;
        Jwk = jwk;
        Thumbprint = Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJwk)));
    }

    /// <summary>The <c>alg</c> header value this key signs with.</summary>
    public string Algorithm { get; }

    /// <summary>The public half as JSON, the way a client embeds it in <c>jwk</c>.</summary>
    public string Jwk { get; }

    /// <summary>
    /// The RFC 7638 thumbprint, computed here from the required members in lexicographic order
    /// the way a client library does it, so that a key authorization the harness publishes is
    /// independent of the ACME Server's own computation.
    /// </summary>
    public string Thumbprint { get; }

    public static AcmeSigningKey Es256() => Ec("nistP256", "P-256", "ES256", HashAlgorithmName.SHA256);

    public static AcmeSigningKey Es384() => Ec("nistP384", "P-384", "ES384", HashAlgorithmName.SHA384);

    public static AcmeSigningKey Es512() => Ec("nistP521", "P-521", "ES512", HashAlgorithmName.SHA512);

    public static AcmeSigningKey Rs256() => FromRsa(RSA.Create(2048));

    /// <summary>Signs with a key the test already holds: the way a certificate's own key signs a revocation.</summary>
    public static AcmeSigningKey FromRsa(RSA rsa)
    {
        RSAParameters parameters = rsa.ExportParameters(includePrivateParameters: false);
        string n = Base64Url.EncodeToString(parameters.Modulus!);
        string e = Base64Url.EncodeToString(parameters.Exponent!);

        return new AcmeSigningKey(
            rsa,
            HashAlgorithmName.SHA256,
            "RS256",
            $$"""{"kty":"RSA","n":"{{n}}","e":"{{e}}"}""",
            $$"""{"e":"{{e}}","kty":"RSA","n":"{{n}}"}""");
    }

    /// <summary>A fresh ML-DSA key of the parameter set the <c>alg</c> name states, embedded as an <c>AKP</c> JWK (RFC 9964).</summary>
    public static AcmeSigningKey MlDsa(string algorithm) => FromMlDsa(
        System.Security.Cryptography.MLDsa.GenerateKey(algorithm switch
        {
            "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
            "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
            _ => MLDsaAlgorithm.MLDsa87,
        }));

    /// <summary>Signs with an ML-DSA key the test already holds: the way a certificate's own key signs a revocation.</summary>
    public static AcmeSigningKey FromMlDsa(MLDsa key)
    {
        string algorithm = key.Algorithm.Name;
        string pub = Base64Url.EncodeToString(key.ExportMLDsaPublicKey());

        return new AcmeSigningKey(
            key,
            default,
            algorithm,
            $$"""{"kty":"AKP","alg":"{{algorithm}}","pub":"{{pub}}"}""",
            $$"""{"alg":"{{algorithm}}","kty":"AKP","pub":"{{pub}}"}""");
    }

    public static AcmeSigningKey For(string algorithm) => algorithm switch
    {
        "RS256" => Rs256(),
        "ES256" => Es256(),
        "ES384" => Es384(),
        "ES512" => Es512(),
        "ML-DSA-44" or "ML-DSA-65" or "ML-DSA-87" => MlDsa(algorithm),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Not an algorithm a test client signs with."),
    };

    public byte[] Sign(byte[] signingInput) => _key switch
    {
        RSA rsa => rsa.SignData(signingInput, _hash, RSASignaturePadding.Pkcs1),
        ECDsa ecdsa => ecdsa.SignData(signingInput, _hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
        MLDsa mlDsa => mlDsa.SignData(signingInput),
        _ => throw new InvalidOperationException("Unexpected key type."),
    };

    public void Dispose() => _key.Dispose();

    /// <summary>Signs with a P-256 key the test already holds: the way a certificate's own key signs a revocation.</summary>
    public static AcmeSigningKey FromEcdsa(ECDsa ecdsa) => ecdsa.KeySize switch
    {
        384 => Ec(ecdsa, "P-384", "ES384", HashAlgorithmName.SHA384),
        521 => Ec(ecdsa, "P-521", "ES512", HashAlgorithmName.SHA512),
        _ => Ec(ecdsa, "P-256", "ES256", HashAlgorithmName.SHA256),
    };

    private static AcmeSigningKey Ec(string curveName, string crv, string algorithm, HashAlgorithmName hash) =>
        Ec(ECDsa.Create(ECCurve.CreateFromFriendlyName(curveName)), crv, algorithm, hash);

    private static AcmeSigningKey Ec(ECDsa ecdsa, string crv, string algorithm, HashAlgorithmName hash)
    {
        ECParameters parameters = ecdsa.ExportParameters(includePrivateParameters: false);
        string x = Base64Url.EncodeToString(parameters.Q.X!);
        string y = Base64Url.EncodeToString(parameters.Q.Y!);

        return new AcmeSigningKey(
            ecdsa,
            hash,
            algorithm,
            $$"""{"kty":"EC","crv":"{{crv}}","x":"{{x}}","y":"{{y}}"}""",
            $$"""{"crv":"{{crv}}","kty":"EC","x":"{{x}}","y":"{{y}}"}""");
    }
}
