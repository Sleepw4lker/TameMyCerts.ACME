using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Domain.Tests.Accounts;

/// <summary>
/// RSA moduli that anyone can factor, built the same way every run from nothing but
/// <see cref="BigInteger"/> arithmetic: no download, no stored key. This file is compiled into the
/// ACME Server's tests as well, which need the same keys on the wire.
/// </summary>
public static class WeakRsaKeys
{
    private static readonly BigInteger s_exponent = 65537;

    private static readonly ConcurrentDictionary<BigInteger, Lazy<BigInteger>> s_primes = new();

    private static readonly int[] s_millerRabinBases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

    /// <summary>A 2048-bit key whose two primes are 2^64 apart: Fermat's method factors it in its first round.</summary>
    public static RSAParameters FermatWeak()
    {
        BigInteger p = NextPrime((BigInteger.One << 1023) + (BigInteger.One << 1022) + 12345);
        BigInteger q = NextPrime(p + (BigInteger.One << 64));

        return FullKey(p, q);
    }

    /// <summary>
    /// Two primes far enough apart that the 100 steps Fermat's method takes cannot reach them, and
    /// so a modulus the check must let through: the weakest real-looking key short of the refused ones.
    /// </summary>
    public static RSAParameters FermatResistantNeighbours()
    {
        BigInteger p = NextPrime((BigInteger.One << 1023) + (BigInteger.One << 1022) + 12345);
        BigInteger q = NextPrime(p + (BigInteger.One << 600));

        return FullKey(p, q);
    }

    /// <summary>
    /// A 2048-bit key built the way a generator with the ROCA flaw (CVE-2017-15361) builds one: each
    /// prime is <c>k * M + (65537^a mod M)</c>, with <c>M</c> the product of the primes up to 167. Its
    /// primes are 2^1020 apart and have no small factor, so only the ROCA check refuses it.
    /// </summary>
    public static RSAParameters RocaWeak() => s_rocaWeak.Value;

    private static readonly Lazy<RSAParameters> s_rocaWeak = new(() =>
    {
        BigInteger p = RocaPrime((BigInteger.One << 1023) + (BigInteger.One << 1022), 1234);
        BigInteger q = RocaPrime((BigInteger.One << 1023) + (BigInteger.One << 1022) + (BigInteger.One << 1020), 4321);

        return FullKey(p, q);
    });

    /// <summary>
    /// The smallest prime of the form <c>k * M + (65537^exponent mod M)</c> at or above
    /// <paramref name="start"/> whose predecessor 65537 does not divide, so that 65537 is a valid
    /// public exponent for it.
    /// </summary>
    private static BigInteger RocaPrime(BigInteger start, int exponent)
    {
        BigInteger primorial = BigInteger.One;

        for (int n = 2; n <= 167; n++)
        {
            primorial *= IsProbablePrime(n) ? n : 1;
        }

        var offset = BigInteger.ModPow(s_exponent, exponent, primorial);

        for (BigInteger k = start / primorial; ; k++)
        {
            BigInteger candidate = (k * primorial) + offset;

            if (candidate >= start && !((candidate - 1) % s_exponent).IsZero && IsProbablePrime(candidate))
            {
                return candidate;
            }
        }
    }

    /// <summary>
    /// A 2048-bit key whose modulus has <paramref name="prime"/> as a factor: the modulus of
    /// <see cref="ModulusWithFactor"/>, with the private exponent that signs for it. Windows cannot
    /// import it as a key pair, since its primes differ in size, so it signs through
    /// <see cref="SigningRequest"/> only; <see cref="RSAParameters.P"/> and the other CRT members are left out.
    /// </summary>
    public static RSAParameters SmallPrimeFactorKey(int prime)
    {
        BigInteger cofactor = new BigInteger(ModulusWithFactor(prime), isUnsigned: true, isBigEndian: true) / prime;
        BigInteger lambda = (prime - 1) * (cofactor - 1) / BigInteger.GreatestCommonDivisor(prime - 1, cofactor - 1);

        return new RSAParameters
        {
            Modulus = ToBytes(prime * cofactor, 256),
            Exponent = s_exponent.ToByteArray(isUnsigned: true, isBigEndian: true),
            D = ToBytes(ModularInverse(s_exponent, lambda), 256),
        };
    }

    /// <summary>
    /// A CSR for the DNS names, without a subject, for the key and signed by it with RSA PKCS#1 v1.5
    /// and SHA-256, computed here from the modulus and the private exponent alone: so any of these
    /// keys can sign, including one Windows cannot import as a key pair.
    /// </summary>
    public static byte[] SigningRequest(RSAParameters key, params string[] dnsNames)
    {
        using var publicKey = RSA.Create(new RSAParameters { Modulus = key.Modulus, Exponent = key.Exponent });
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), new PublicKey(publicKey), HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder names = new();

        foreach (string name in dnsNames)
        {
            names.AddDnsName(name);
        }

        request.CertificateExtensions.Add(names.Build());

        return request.CreateSigningRequest(new RawRsaSignatureGenerator(key));
    }

    /// <summary>RSASSA-PKCS1-v1_5 with SHA-256 as the textbook computes it: the encoded hash to the power of the private exponent.</summary>
    private sealed class RawRsaSignatureGenerator(RSAParameters key) : X509SignatureGenerator
    {
        // DigestInfo for SHA-256 (RFC 8017 §9.2, note 1), followed by the 32-octet hash.
        private static readonly byte[] s_sha256DigestInfoPrefix = Convert.FromHexString("3031300d060960864801650304020105000420");

        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) =>
            Convert.FromHexString("300d06092a864886f70d01010b0500");

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm)
        {
            int length = key.Modulus!.Length;
            byte[] encoded = new byte[length];
            byte[] digestInfo = [.. s_sha256DigestInfoPrefix, .. SHA256.HashData(data)];
            encoded[1] = 0x01;
            encoded.AsSpan(2, length - digestInfo.Length - 3).Fill(0xff);
            digestInfo.CopyTo(encoded, length - digestInfo.Length);

            var signature = BigInteger.ModPow(
                new BigInteger(encoded, isUnsigned: true, isBigEndian: true),
                new BigInteger(key.D, isUnsigned: true, isBigEndian: true),
                new BigInteger(key.Modulus, isUnsigned: true, isBigEndian: true));

            return ToBytes(signature, length);
        }

        protected override PublicKey BuildPublicKey()
        {
            using var publicKey = RSA.Create(new RSAParameters { Modulus = key.Modulus, Exponent = key.Exponent });

            return new PublicKey(publicKey);
        }
    }

    /// <summary>A 2048-bit modulus with <paramref name="prime"/> as a factor (the cofactor is a large prime).</summary>
    public static byte[] ModulusWithFactor(int prime)
    {
        // The product lands at about 1.25 * 2^2047, so it has exactly 2048 bits whatever the prime.
        BigInteger cofactor = NextPrime(((BigInteger.One << 2047) + (BigInteger.One << 2045)) / prime);

        return ToBytes(prime * cofactor, 256);
    }

    /// <summary>
    /// A modulus of exactly <paramref name="bits"/> bits that only a size floor refuses: 757 times a
    /// prime, so it is odd, has no prime factor the small-factor check tries, and its factors are too
    /// far apart for Fermat's method. Its top octet is below 0x80 unless the bit count is a multiple of 8.
    /// </summary>
    public static byte[] ModulusOfBits(int bits)
    {
        // The product lands at about 1.25 * 2^(bits - 1), so it has exactly that many bits.
        BigInteger cofactor = NextPrime(((BigInteger.One << (bits - 1)) + (BigInteger.One << (bits - 3))) / 757);

        return (757 * cofactor).ToByteArray(isUnsigned: true, isBigEndian: true);
    }

    /// <summary>The public key with this modulus (and exponent 65537) as the JWK a client sends.</summary>
    public static string Jwk(byte[] modulus, string exponent = "AQAB") =>
        $$"""{"kty":"RSA","n":"{{Base64Url.EncodeToString(modulus)}}","e":"{{exponent}}"}""";

    public static string Jwk(RSAParameters parameters) => Jwk(parameters.Modulus!);

    /// <summary>
    /// The smallest prime above <paramref name="start"/> (Miller-Rabin with the first twelve primes as bases).
    /// The search for each distinct start runs once per test process, however many tests ask for it.
    /// </summary>
    public static BigInteger NextPrime(BigInteger start) =>
        s_primes.GetOrAdd(start, key => new Lazy<BigInteger>(() => Search(key))).Value;

    private static BigInteger Search(BigInteger start)
    {
        BigInteger candidate = start.IsEven ? start + 1 : start;

        // Candidates with a small factor are skipped without a Miller-Rabin round: each residue is
        // carried along as the candidate steps by two. The answer is the same as testing every odd number.
        int[] primes = s_sievePrimes.Value;
        int[] residues = new int[primes.Length];

        for (int i = 0; i < primes.Length; i++)
        {
            residues[i] = (int)(candidate % primes[i]);
        }

        while (true)
        {
            bool hasSmallFactor = false;

            for (int i = 0; i < primes.Length; i++)
            {
                hasSmallFactor |= residues[i] == 0 && candidate != primes[i];
                residues[i] = (residues[i] + 2) % primes[i];
            }

            if (!hasSmallFactor && IsProbablePrime(candidate))
            {
                return candidate;
            }

            candidate += 2;
        }
    }

    private static readonly Lazy<int[]> s_sievePrimes = new(() =>
    {
        const int limit = 20000;
        bool[] composite = new bool[limit];
        List<int> primes = [];

        for (int n = 3; n < limit; n += 2)
        {
            if (composite[n])
            {
                continue;
            }

            primes.Add(n);

            for (int multiple = n * n; multiple < limit; multiple += 2 * n)
            {
                composite[multiple] = true;
            }
        }

        return [.. primes];
    });

    public static bool IsProbablePrime(BigInteger n)
    {
        if (n < 2)
        {
            return false;
        }

        foreach (int b in s_millerRabinBases)
        {
            if (n == b)
            {
                return true;
            }

            if ((n % b).IsZero)
            {
                return false;
            }
        }

        BigInteger d = n - 1;
        int r = 0;

        while (d.IsEven)
        {
            d >>= 1;
            r++;
        }

        foreach (int b in s_millerRabinBases)
        {
            var x = BigInteger.ModPow(b, d, n);

            if (x.IsOne || x == n - 1)
            {
                continue;
            }

            bool composite = true;

            for (int i = 1; i < r && composite; i++)
            {
                x = BigInteger.ModPow(x, 2, n);
                composite = x != n - 1;
            }

            if (composite)
            {
                return false;
            }
        }

        return true;
    }

    private static RSAParameters FullKey(BigInteger p, BigInteger q)
    {
        BigInteger lambda = (p - 1) * (q - 1) / BigInteger.GreatestCommonDivisor(p - 1, q - 1);
        BigInteger d = ModularInverse(s_exponent, lambda);
        const int half = 128;

        return new RSAParameters
        {
            Modulus = ToBytes(p * q, 256),
            Exponent = s_exponent.ToByteArray(isUnsigned: true, isBigEndian: true),
            D = ToBytes(d, 256),
            P = ToBytes(p, half),
            Q = ToBytes(q, half),
            DP = ToBytes(d % (p - 1), half),
            DQ = ToBytes(d % (q - 1), half),
            InverseQ = ToBytes(ModularInverse(q, p), half),
        };
    }

    private static BigInteger ModularInverse(BigInteger a, BigInteger modulus)
    {
        BigInteger oldR = a % modulus, r = modulus, oldS = 1, s = 0;

        while (!r.IsZero)
        {
            BigInteger quotient = oldR / r;
            (oldR, r) = (r, oldR - (quotient * r));
            (oldS, s) = (s, oldS - (quotient * s));
        }

        return ((oldS % modulus) + modulus) % modulus;
    }

    private static byte[] ToBytes(BigInteger value, int length)
    {
        byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);

        if (bytes.Length > length)
        {
            throw new InvalidOperationException("The value does not fit.");
        }

        byte[] padded = new byte[length];
        bytes.CopyTo(padded, length - bytes.Length);

        return padded;
    }
}
