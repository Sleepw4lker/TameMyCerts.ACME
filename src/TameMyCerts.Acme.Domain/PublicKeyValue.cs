using System.Formats.Asn1;
using System.Numerics;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// Whether two SubjectPublicKeyInfo encodings hold the same key, compared by what the key is rather
/// than by how it was written: wherever the ACME Server asks whether one key is another (a CSR for
/// the Account key, a certificate for the CSR's key, a revocation signed with the certificate's key).
/// </summary>
/// <remarks>
/// <para>
/// The same key has more than one encoding. An rsaEncryption AlgorithmIdentifier may carry its NULL
/// parameters or leave them out, and the platform reads both, so a comparison of octets takes a key
/// for another one and lets a CSR for the Account key through. An RSA key is therefore compared by
/// its modulus and public exponent, as integers.
/// </para>
/// <para>
/// Every other algorithm is compared by its object identifier, its parameters (an EC key's named
/// curve; none for ML-DSA, whose object identifier is the parameter set) and the octets of the key
/// itself (an EC key's point, an ML-DSA public key), which have one encoding each. A compressed EC
/// point would be a second encoding of a point, but no CSR carries one: it is refused as no key.
/// </para>
/// <para>
/// An encoding that cannot be read holds no key, and so is the same key as nothing.
/// </para>
/// </remarks>
internal static class PublicKeyValue
{
    /// <summary>Whether both DER SubjectPublicKeyInfo encodings hold the same key.</summary>
    public static bool AreSame(ReadOnlyMemory<byte> subjectPublicKeyInfo, ReadOnlyMemory<byte> otherSubjectPublicKeyInfo) =>
        Of(subjectPublicKeyInfo) is string value && string.Equals(value, Of(otherSubjectPublicKeyInfo), StringComparison.Ordinal);

    /// <summary>The key as one text that is equal exactly when the key is, or null when the bytes hold no key.</summary>
    private static string? Of(ReadOnlyMemory<byte> subjectPublicKeyInfo)
    {
        try
        {
            // RFC 5280 §4.1: SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier,
            // subjectPublicKey BIT STRING }, and AlgorithmIdentifier ::= SEQUENCE { algorithm OID,
            // parameters ANY OPTIONAL }.
            AsnReader info = new AsnReader(subjectPublicKeyInfo, AsnEncodingRules.DER).ReadSequence();
            AsnReader algorithm = info.ReadSequence();
            string oid = algorithm.ReadObjectIdentifier();
            byte[] key = info.ReadBitString(out int unusedBits);

            if (oid is Oids.RsaEncryption)
            {
                (BigInteger modulus, BigInteger exponent) = RsaPublicKeyRule.Read(key);

                return $"{oid} {modulus:X} {exponent:X}";
            }

            // Stryker disable once String: any text that is not hexadecimal tells absent parameters apart from present ones as well
            string parameters = algorithm.HasData ? Convert.ToHexString(algorithm.ReadEncodedValue().Span) : string.Empty;

            return $"{oid} {parameters} {unusedBits} {Convert.ToHexString(key)}";
        }
        // Stryker disable once Block: without the block the method returns its type's default, which is this null
        catch (AsnContentException)
        {
            return null;
        }
    }
}
