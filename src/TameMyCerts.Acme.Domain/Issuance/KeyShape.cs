using System.Formats.Asn1;
using System.Globalization;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// What kind of key a CSR is for, read from its SubjectPublicKeyInfo: the algorithm, with the
/// curve or parameter set, and for RSA the modulus size. What a Certificate Template is matched
/// against.
/// </summary>
/// <remarks>
/// Read from the encoding rather than through the platform's key classes, so that an ML-DSA key is
/// recognised on a host whose CNG has no post-quantum support, and can then be refused with a
/// reason rather than with whatever the platform throws.
/// </remarks>
/// <param name="Algorithm">The algorithm, or null when it is one this ACME Server does not match templates against.</param>
/// <param name="AlgorithmOid">The algorithm's object identifier as the request spells it, for a refusal to name.</param>
/// <param name="RsaKeySize">The modulus size in bits for an RSA key, and zero for every other kind.</param>
public sealed record KeyShape(KeyAlgorithm? Algorithm, string AlgorithmOid, int RsaKeySize)
{
    private const string EcPublicKey = "1.2.840.10045.2.1";
    private const string CurveP256 = "1.2.840.10045.3.1.7";
    private const string CurveP384 = "1.3.132.0.34";
    private const string CurveP521 = "1.3.132.0.35";
    private const string MlDsa44 = "2.16.840.1.101.3.4.3.17";
    private const string MlDsa65 = "2.16.840.1.101.3.4.3.18";
    private const string MlDsa87 = "2.16.840.1.101.3.4.3.19";
    private const string OnCurve = " on curve ";
    private const string EcP256 = EcPublicKey + OnCurve + CurveP256;
    private const string EcP384 = EcPublicKey + OnCurve + CurveP384;
    private const string EcP521 = EcPublicKey + OnCurve + CurveP521;

    /// <summary>Reads the shape of the key out of a DER SubjectPublicKeyInfo.</summary>
    /// <exception cref="AsnContentException">The bytes are not a SubjectPublicKeyInfo, or an RSA key's RSAPublicKey in it is not DER.</exception>
    public static KeyShape Of(byte[] subjectPublicKeyInfo)
    {
        // RFC 5280 §4.1: SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier,
        // subjectPublicKey BIT STRING }, and AlgorithmIdentifier ::= SEQUENCE { algorithm OID,
        // parameters ANY OPTIONAL }.
        AsnReader info = new AsnReader(subjectPublicKeyInfo, AsnEncodingRules.DER).ReadSequence();
        AsnReader algorithm = info.ReadSequence();
        string oid = algorithm.ReadObjectIdentifier();

        switch (oid)
        {
            case Oids.RsaEncryption:
                return Recorded(oid, RsaModulusBits(info.ReadBitString(out _)));

            case EcPublicKey:
                // RFC 5480 §2.1.1: the parameters name the curve, and only a named curve is a key
                // a Certificate Template can name.
                string? curve = algorithm.HasData && algorithm.PeekTag() == Asn1Tag.ObjectIdentifier
                    ? algorithm.ReadObjectIdentifier()
                    : null;

                return Recorded(curve is null ? oid : $"{oid}{OnCurve}{curve}", rsaKeySize: 0);

            default:
                return Recorded(oid, rsaKeySize: 0);
        }
    }

    /// <summary>
    /// The shape of a key from its <see cref="AlgorithmOid"/> and <see cref="RsaKeySize"/> alone,
    /// which is all an Issuance Record keeps of it (ADR 0062): the algorithm follows from the
    /// first, exactly as <see cref="Of"/> reads it.
    /// </summary>
    public static KeyShape Recorded(string algorithmOid, int rsaKeySize) =>
        new(
            algorithmOid switch
            {
                Oids.RsaEncryption => KeyAlgorithm.Rsa,
                EcP256 => KeyAlgorithm.EcdsaP256,
                EcP384 => KeyAlgorithm.EcdsaP384,
                EcP521 => KeyAlgorithm.EcdsaP521,
                MlDsa44 => KeyAlgorithm.MlDsa44,
                MlDsa65 => KeyAlgorithm.MlDsa65,
                MlDsa87 => KeyAlgorithm.MlDsa87,
                _ => null,
            },
            algorithmOid,
            rsaKeySize);

    /// <summary>The key as a person reads it: the algorithm, and for RSA the size.</summary>
    public string Describe() => Algorithm switch
    {
        null => $"of an algorithm this ACME Server does not support ({AlgorithmOid})",
        KeyAlgorithm.Rsa => $"RSA {RsaKeySize}",
        KeyAlgorithm value => KeyAlgorithms.Describe(value),
    };

    /// <summary>
    /// The key as a sentence names it: <c>RSA keys of 2048 bits</c>, <c>ECDSA P-256 keys</c>,
    /// and by its OID for an algorithm the ACME Server does not recognise.
    /// </summary>
    public string Phrase() => Algorithm switch
    {
        KeyAlgorithm.Rsa => $"RSA keys of {RsaKeySize.ToString(CultureInfo.InvariantCulture)} bits",
        KeyAlgorithm algorithm => $"{KeyAlgorithms.Describe(algorithm)} keys",
        null => $"keys of the algorithm {AlgorithmOid}",
    };

    /// <summary>
    /// The modulus size as the RSAPublicKey writes it. A modulus that is not positive has no size a
    /// Certificate Template could be matched against; <see cref="RsaPublicKeyRule"/> refuses it.
    /// </summary>
    private static int RsaModulusBits(byte[] rsaPublicKey) =>
        (int)RsaPublicKeyRule.Read(rsaPublicKey).Modulus.GetBitLength();
}
