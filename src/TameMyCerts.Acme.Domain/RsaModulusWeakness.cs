using System.Numerics;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// The cheap checks that catch an RSA modulus anyone can factor: a small prime factor, the structure
/// of a key from a generator with the ROCA flaw (CVE-2017-15361), and two prime factors close enough
/// together for Fermat's method. They are the checks the reference implementation (Boulder) makes,
/// with the same limits, and need no more than <see cref="BigInteger"/>. One implementation for every
/// key the ACME Server holds to them: an Account key and the key of a CSR.
/// </summary>
/// <remarks>
/// A modulus from a sound key generator trips none of them: its prime factors are both large, its
/// residues match the ROCA structure at all 38 primes by chance only about once in 2^27 keys, and
/// two independent random primes of half the modulus' size differ far beyond what the 100 steps
/// Fermat's method is given can bridge.
/// </remarks>
internal static class RsaModulusWeakness
{
    /// <summary>Every prime below this has been tried as a factor; Boulder's limit.</summary>
    private const int SmallPrimeLimit = 752;

    /// <summary>How many candidates for the larger factor Fermat's method tries; Boulder's limit.</summary>
    private const int FermatRounds = 100;

    /// <summary>The generator whose powers the primes of a key with the ROCA flaw are built from.</summary>
    private const int RocaGenerator = 65537;

    /// <summary>The largest prime the ROCA structure is read at: every odd prime up to it, as in Boulder's check.</summary>
    private const int RocaPrimeLimit = 167;

    private static readonly int[] s_smallPrimes = PrimesBelow(SmallPrimeLimit);

    private static readonly (int Prime, bool[] IsPower)[] s_rocaResidues = RocaResidues();

    /// <summary>
    /// What makes this modulus one anyone can factor, as the rest of a sentence about the modulus
    /// ("has the small prime factor 3"), or <see langword="null"/> when it passes. Each caller words
    /// the refusal for its own path around it.
    /// </summary>
    public static string? Find(BigInteger modulus)
    {
        foreach (int prime in s_smallPrimes)
        {
            if ((modulus % prime).IsZero)
            {
                return $"has the small prime factor {prime}";
            }
        }

        if (HasRocaStructure(modulus))
        {
            return "has the structure of a key from a generator with the ROCA flaw (CVE-2017-15361), which can be factored";
        }

        if (HasCloseFactors(modulus))
        {
            return "has two prime factors close enough together to be found by Fermat's method";
        }

        return null;
    }

    /// <summary>
    /// The ROCA structure as Boulder's check (rocacheck) reads it: a generator with the flaw builds
    /// each prime as <c>k * M + (65537^a mod M)</c>, where <c>M</c> is a product of small primes, so
    /// the modulus modulo each of those primes is a power of 65537. One residue that is not clears it.
    /// </summary>
    internal static bool HasRocaStructure(BigInteger modulus)
    {
        foreach ((int prime, bool[] isPower) in s_rocaResidues)
        {
            if (!isPower[(int)(modulus % prime)])
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Fermat's method as Boulder's <c>checkPrimeFactorsTooClose</c> runs it: for <c>a</c> from the
    /// ceiling of the square root of <c>n</c>, whether <c>a² − n</c> is a perfect square, which it
    /// is exactly when <c>n = (a − b)(a + b)</c>.
    /// </summary>
    internal static bool HasCloseFactors(BigInteger n)
    {
        BigInteger a = IntegerSquareRoot(n);

        if (a * a < n)
        {
            a += BigInteger.One;
        }

        for (int round = 0; round < FermatRounds; round++)
        {
            BigInteger bSquared = (a * a) - n;
            BigInteger b = IntegerSquareRoot(bSquared);

            if (b * b == bSquared)
            {
                return true;
            }

            a += BigInteger.One;
        }

        return false;
    }

    /// <summary>The largest integer whose square does not exceed <paramref name="n"/>, by Newton's method.</summary>
    internal static BigInteger IntegerSquareRoot(BigInteger n)
    {
        if (n.IsZero)
        {
            return BigInteger.Zero;
        }

        // Starts at a power of two above the root, from where the iteration only ever decreases.
        BigInteger x = BigInteger.One << (int)((n.GetBitLength() + 1) / 2);

        while (true)
        {
            // Stryker disable once Bitwise: x and n / x are positive, and a positive number shifts the same whether the shift is signed or unsigned
            BigInteger next = (x + (n / x)) >> 1;

            if (next >= x)
            {
                return x;
            }

            x = next;
        }
    }

    /// <summary>For each odd prime up to <see cref="RocaPrimeLimit"/>, which of its residues are powers of <see cref="RocaGenerator"/>.</summary>
    private static (int Prime, bool[] IsPower)[] RocaResidues() =>
        [.. PrimesBelow(RocaPrimeLimit + 1).Where(prime => prime != 2).Select(prime =>
        {
            bool[] isPower = new bool[prime];
            int power = 1;

            do
            {
                isPower[power] = true;
                power = (int)((long)power * RocaGenerator % prime);
            }
            while (power != 1);

            return (prime, isPower);
        })];

    private static int[] PrimesBelow(int limit)
    {
        List<int> primes = [];

        for (int candidate = 2; candidate < limit; candidate++)
        {
            if (primes.All(prime => candidate % prime != 0))
            {
                primes.Add(candidate);
            }
        }

        return [.. primes];
    }
}
