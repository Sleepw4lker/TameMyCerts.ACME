using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// The kind of key in a SubjectPublicKeyInfo as the platform's own key classes read it,
/// independently of <see cref="KeyShape"/>: what a mutation test compares its reading with.
/// </summary>
internal static class ReferenceKeyShape
{
    /// <summary>
    /// The algorithm, with the modulus's bit length for RSA and zero otherwise, as the platform imports the
    /// key; the algorithm is null for a key the platform reads but no Certificate Template can name
    /// (an explicit or unknown curve, an unknown algorithm). Null altogether when the platform
    /// cannot import the key, or reads it from fewer bytes than were given.
    /// </summary>
    public static (KeyAlgorithm? Algorithm, int RsaKeySize)? Of(byte[] subjectPublicKeyInfo)
    {
        PublicKey key;

        try
        {
            key = PublicKey.CreateFromSubjectPublicKeyInfo(subjectPublicKeyInfo, out int read);

            if (read != subjectPublicKeyInfo.Length)
            {
                return null;
            }
        }
        catch (CryptographicException)
        {
            return null;
        }

        try
        {
            switch (key.Oid.Value)
            {
                case "1.2.840.113549.1.1.1":
                    using (RSA rsa = key.GetRSAPublicKey()!)
                    {
                        // The modulus's bit length, which is a key's size (#1176): RSA.KeySize
                        // rounds it up to whole octets, which only a hand-made key tells apart.
                        byte[] modulus = rsa.ExportParameters(includePrivateParameters: false).Modulus!;

                        return (KeyAlgorithm.Rsa, (int)new BigInteger(modulus, isUnsigned: true, isBigEndian: true).GetBitLength());
                    }

                case "1.2.840.10045.2.1":
                    using (ECDsa ecdsa = key.GetECDsaPublicKey()!)
                    {
                        ECCurve curve = ecdsa.ExportParameters(includePrivateParameters: false).Curve;
                        KeyAlgorithm? algorithm = curve.IsNamed
                            ? curve.Oid.Value switch
                            {
                                "1.2.840.10045.3.1.7" => KeyAlgorithm.EcdsaP256,
                                "1.3.132.0.34" => KeyAlgorithm.EcdsaP384,
                                "1.3.132.0.35" => KeyAlgorithm.EcdsaP521,
                                _ => null,
                            }
                            : null;

                        return (algorithm, 0);
                    }

                case "2.16.840.1.101.3.4.3.17" or "2.16.840.1.101.3.4.3.18" or "2.16.840.1.101.3.4.3.19":
                    if (!MLDsa.IsSupported)
                    {
                        return null;
                    }

                    // The platform's reader of an ML-DSA SubjectPublicKeyInfo is still marked for
                    // evaluation only, so the key is imported from the BIT STRING the platform read.
                    (MLDsaAlgorithm parameterSet, KeyAlgorithm mlDsaAlgorithm) = key.Oid.Value switch
                    {
                        "2.16.840.1.101.3.4.3.17" => (MLDsaAlgorithm.MLDsa44, KeyAlgorithm.MlDsa44),
                        "2.16.840.1.101.3.4.3.18" => (MLDsaAlgorithm.MLDsa65, KeyAlgorithm.MlDsa65),
                        _ => (MLDsaAlgorithm.MLDsa87, KeyAlgorithm.MlDsa87),
                    };

                    if (key.EncodedParameters?.RawData.Length is not (null or 0))
                    {
                        return null;
                    }

                    try
                    {
                        MLDsa.ImportMLDsaPublicKey(parameterSet, key.EncodedKeyValue.RawData).Dispose();
                    }
                    catch (ArgumentException)
                    {
                        // The platform refuses a key that is not the size its parameter set fixes
                        // (FIPS 204 table 2) with ArgumentException rather than CryptographicException:
                        // a key it cannot import, whichever of the three parameter sets (#1190).
                        return null;
                    }

                    return (mlDsaAlgorithm, 0);

                default:
                    return (null, 0);
            }
        }
        catch (Exception exception) when (exception is CryptographicException or PlatformNotSupportedException)
        {
            return null;
        }
    }
}
