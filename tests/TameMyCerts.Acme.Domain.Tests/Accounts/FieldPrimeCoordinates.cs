using System.Buffers.Text;
using System.Numerics;

namespace TameMyCerts.Acme.Domain.Tests.Accounts;

/// <summary>
/// Points of P-256, P-384 and P-521 written with a coordinate at or above the field prime p: the
/// same point as far as arithmetic mod p goes, but not a key (SEC 1 §3.2.2.1 asks for coordinates
/// in [0, p-1]). A platform that reduced such a coordinate instead of refusing it would give one
/// public key two encodings, so two thumbprints. This file is compiled into the ACME Server's tests
/// as well, which send the same points on the wire.
/// </summary>
/// <remarks>
/// On P-256 and P-384 a coordinate plus p only fits the coordinate length when the coordinate is
/// below 2^n - p, which no generated key's coordinate is. The points below were found once with a
/// scratch program: the smallest x with a point on the curve, the smallest y with a point, and the
/// point whose x is 0. Their private keys are unknown, which a public key does not need.
/// </remarks>
public static class FieldPrimeCoordinates
{
    /// <summary>The field prime of the curve.</summary>
    public static BigInteger Prime(string curve) => curve switch
    {
        "P-256" => (BigInteger.One << 256) - (BigInteger.One << 224) + (BigInteger.One << 192) + (BigInteger.One << 96) - 1,
        "P-384" => (BigInteger.One << 384) - (BigInteger.One << 128) - (BigInteger.One << 96) + (BigInteger.One << 32) - 1,
        _ => (BigInteger.One << 521) - 1,
    };

    /// <summary>The octet length of a coordinate of the curve.</summary>
    public static int CoordinateLength(string curve) => curve switch
    {
        "P-256" => 32,
        "P-384" => 48,
        _ => 66,
    };

    /// <summary>
    /// A point of the curve in its canonical form, and the same point with the coordinate the variant
    /// names written as itself plus p, at the curve's own coordinate length: "x + p", "y + p", or
    /// "x = p" for the point whose x is 0.
    /// </summary>
    public static (byte[] X, byte[] Y, byte[] RaisedX, byte[] RaisedY) Point(string curve, string variant)
    {
        (string x, string y) = (curve, variant) switch
        {
            ("P-256", "x + p") => ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAU", "RZJDuapYGAb-kTvOmYF63hHKUDxk2aPFM0FcCDJI-8w"),
            ("P-256", "y + p") => ("CeeNTvYNBfdQ9mNiCQkrxDy91rR-EaneIKn-sqULuWw", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"),
            ("P-256", _) => ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "ZkhceA4vg9ckM71dhKBrtlQcKvMdrocXKL-FahdPk_Q"),
            ("P-384", "x + p") => (
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC",
                "jN6tu9BJEaPBkx4m3z-mQ53KnH6yhvvUb8MZ8OK7eAIyuvV4JfwMGRKtov7-hAJM"),
            ("P-384", "y + p") => (
                "ImGyv2BcIvLzrvYzhxmyxIY4itUkBxmlJXMVlp7wG6J_ChBMiXBHc6gf2r7mq1x4",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"),
            ("P-384", _) => (
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "wwZhD7CuWhWc9FwGBp8ipsXrNkHGAtQt6ixLT3VVB5NAbYDSuRrVT5BIvUh68a3h"),
            (_, "x + p") => (
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
                "ABDlm-k8TyacAmnHnir9ZdauqptwHqzBlPs-4D30eEm_VQ7GNuvuDd1KFvHNlAZgWvOPWEVndw4_Jy1ojIMuhDVk"),
            (_, "y + p") => (
                "ANnLejLas0L4Y-2zQPPqYd34M-dVzma7GpGKQnFLoFvN9P8QmU9hap2AzQtIsybjqKKo9WNNgkh1tucft83de1AY",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"),
            _ => (
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "AS3xNgFZSog-8tk15Eu5C_TWYZt05Sr3VS-XdpARwHGetDnPqyqI1A_lmivtH0NVcWmi0KLM0oDGB7krv1H_4LB4"),
        };
        byte[] canonicalX = Base64Url.DecodeFromChars(x);
        byte[] canonicalY = Base64Url.DecodeFromChars(y);

        return variant is "y + p"
            ? (canonicalX, canonicalY, canonicalX, Raised(curve, canonicalY))
            : (canonicalX, canonicalY, Raised(curve, canonicalX), canonicalY);
    }

    /// <summary>The coordinate plus p, big-endian at the curve's coordinate length; it must still fit.</summary>
    public static byte[] Raised(string curve, byte[] coordinate)
    {
        BigInteger raised = new BigInteger(coordinate, isUnsigned: true, isBigEndian: true) + Prime(curve);
        byte[] octets = raised.ToByteArray(isUnsigned: true, isBigEndian: true);
        int length = CoordinateLength(curve);

        if (octets.Length > length)
        {
            throw new ArgumentException($"The coordinate plus p does not fit {length} octets.", nameof(coordinate));
        }

        byte[] padded = new byte[length];
        octets.CopyTo(padded, length - octets.Length);

        return padded;
    }
}
