using System.Numerics;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Tests.Accounts;

namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// The checks for an RSA modulus anyone can factor, the one suite for them. The Account key and the
/// CSR call them, and their own tests only show that they do and how they word the refusal.
/// </summary>
public sealed class RsaModulusWeaknessTests
{
    private static BigInteger Modulus(byte[] modulus) => new(modulus, isUnsigned: true, isBigEndian: true);

    [Theory]
    [InlineData(3)]
    [InlineData(751)]
    public void A_modulus_with_a_small_prime_factor_names_it(int prime)
    {
        Assert.Equal($"has the small prime factor {prime}", RsaModulusWeakness.Find(Modulus(WeakRsaKeys.ModulusWithFactor(prime))));
    }

    [Fact]
    public void A_modulus_with_a_prime_factor_just_above_the_limit_is_not_refused_for_it()
    {
        // 757 is the first prime above 751, the last one the check tries.
        Assert.Null(RsaModulusWeakness.Find(Modulus(WeakRsaKeys.ModulusWithFactor(757))));
    }

    [Fact]
    public void A_modulus_whose_two_primes_are_close_together_is_found_by_Fermat_s_method()
    {
        Assert.Equal(
            "has two prime factors close enough together to be found by Fermat's method",
            RsaModulusWeakness.Find(Modulus(WeakRsaKeys.FermatWeak().Modulus!)));
    }

    [Fact]
    public void Two_primes_too_far_apart_for_Fermat_s_method_to_bridge_in_100_rounds_are_accepted()
    {
        Assert.Null(RsaModulusWeakness.Find(Modulus(WeakRsaKeys.FermatResistantNeighbours().Modulus!)));
    }

    [Fact]
    public void A_modulus_from_a_generator_with_the_ROCA_flaw_is_found()
    {
        Assert.Equal(
            "has the structure of a key from a generator with the ROCA flaw (CVE-2017-15361), which can be factored",
            RsaModulusWeakness.Find(Modulus(WeakRsaKeys.RocaWeak().Modulus!)));
    }

    public static TheoryData<int> RocaPrimes => [.. OddPrimesUpTo(167)];

    [Theory]
    [MemberData(nameof(RocaPrimes))]
    public void A_modulus_that_misses_the_ROCA_structure_at_a_single_prime_is_not_found_for_it(int prime)
    {
        // Adding a multiple of the product of every other prime changes the residue at this prime
        // only; the first such residue that is no power of 65537 takes the modulus off the structure.
        BigInteger modulus = Modulus(WeakRsaKeys.RocaWeak().Modulus!);
        BigInteger others = OddPrimesUpTo(167).Where(other => other != prime).Aggregate(BigInteger.One, (product, other) => product * other);
        HashSet<int> powers = PowersOf65537Modulo(prime);
        BigInteger off = Enumerable.Range(1, prime - 1)
            .Select(step => modulus + (2 * step * others))
            .First(candidate => !powers.Contains((int)(candidate % prime)));

        Assert.False(RsaModulusWeakness.HasRocaStructure(off));
        Assert.True(RsaModulusWeakness.HasRocaStructure(modulus + (2 * others * prime)));
    }

    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(4096)]
    public void A_modulus_a_sound_key_generator_made_passes(int bits)
    {
        using var key = RSA.Create(bits);

        Assert.Null(RsaModulusWeakness.Find(Modulus(key.ExportParameters(false).Modulus!)));
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(99, true)]
    [InlineData(100, false)]
    [InlineData(101, false)]
    public void Fermat_s_method_gives_up_after_exactly_100_rounds(int round, bool found)
    {
        // n = a^2 - b^2 with b just above sqrt(2 * a * round) makes ceil(sqrt(n)) = a - round, so
        // the method reaches a in its (round + 1)th attempt. The factors need not be prime for that.
        BigInteger a = (BigInteger.One << 200) + 1;
        BigInteger b = RsaModulusWeakness.IntegerSquareRoot(2 * a * round) + 1;

        Assert.Equal(found, RsaModulusWeakness.HasCloseFactors((a * a) - (b * b)));
    }

    [Fact]
    public void A_perfect_square_modulus_is_found_in_the_first_round()
    {
        Assert.True(RsaModulusWeakness.HasCloseFactors(BigInteger.Pow(WeakRsaKeys.NextPrime(BigInteger.One << 100), 2)));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 1)]
    [InlineData(2, 1)]
    [InlineData(3, 1)]
    [InlineData(4, 2)]
    [InlineData(8, 2)]
    [InlineData(9, 3)]
    [InlineData(15, 3)]
    [InlineData(16, 4)]
    [InlineData(long.MaxValue, 3037000499)]
    public void The_integer_square_root_is_the_largest_integer_whose_square_fits(long n, long expected)
    {
        Assert.Equal(expected, (long)RsaModulusWeakness.IntegerSquareRoot(n));
    }

    [Fact]
    public void The_integer_square_root_is_exact_around_large_perfect_squares()
    {
        foreach (int bits in new[] { 63, 64, 65, 127, 1024, 2047, 2048 })
        {
            BigInteger root = (BigInteger.One << bits) + 12345;
            BigInteger square = root * root;

            Assert.Equal(root, RsaModulusWeakness.IntegerSquareRoot(square));
            Assert.Equal(root, RsaModulusWeakness.IntegerSquareRoot(square + (2 * root)));
            Assert.Equal(root - 1, RsaModulusWeakness.IntegerSquareRoot(square - 1));
        }
    }

    private static IEnumerable<int> OddPrimesUpTo(int limit) =>
        Enumerable.Range(3, limit - 2).Where(n => Enumerable.Range(2, n - 2).All(divisor => n % divisor != 0));

    /// <summary>The residues modulo <paramref name="prime"/> that are powers of 65537, computed here rather than by the code under test.</summary>
    private static HashSet<int> PowersOf65537Modulo(int prime)
    {
        HashSet<int> powers = [];
        long power = 1;

        while (powers.Add((int)power))
        {
            power = power * 65537 % prime;
        }

        return powers;
    }
}
