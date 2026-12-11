using System.Buffers.Text;
using System.Text;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// Round-trip properties of base64url as RFC 7515 §2 writes it (RFC 8555 §6.1), over seeded random
/// and mutated inputs: every byte string survives the round trip, and every text that is accepted
/// is the one canonical spelling of the bytes it decodes to. Each finding names its seed and
/// iteration.
/// </summary>
public sealed class StrictBase64UrlPropertyTests
{
    private const int Seed = 1121;
    private const int Iterations = 2000;

    /// <summary>The alphabet, plus what RFC 7515 §2 rules out and what the platform's decoder might let through.</summary>
    private const string Characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ \t\r\n.%é";

    [Fact]
    public void Random_bytes_survive_encoding_and_decoding()
    {
        Random random = new(Seed);
        MutationFindings findings = new();

        for (int iteration = 0; iteration < Iterations; iteration++)
        {
            byte[] bytes = new byte[random.Next(0, 70)];
            random.NextBytes(bytes);

            findings.Check(Case(iteration, "random bytes", bytes), bytes, () =>
            {
                string encoded = Base64Url.EncodeToString(bytes);

                return !StrictBase64Url.TryDecode(encoded, out byte[]? decoded)
                    ? $"refused its own encoding '{encoded}'"
                    : decoded.AsSpan().SequenceEqual(bytes)
                        ? null
                        : $"decoded '{encoded}' to {Convert.ToHexString(decoded)}";
            });
        }

        findings.AssertNone(minimum: Iterations);
    }

    [Fact]
    public void Every_random_text_accepted_is_the_canonical_encoding_of_its_bytes()
    {
        Random random = new(Seed);
        MutationFindings findings = new();
        int accepted = 0;

        for (int iteration = 0; iteration < Iterations; iteration++)
        {
            // Mostly the alphabet, so that a fair share of the texts is accepted at all.
            char[] characters = new char[random.Next(0, 12)];

            for (int index = 0; index < characters.Length; index++)
            {
                characters[index] = Characters[random.Next(random.Next(4) is 0 ? Characters.Length : 64)];
            }

            string text = new(characters);
            byte[] sample = Encoding.UTF8.GetBytes(text);

            findings.Check(Case(iteration, "random text", sample), sample, () =>
            {
                string? violation = CanonicalWhenAccepted(text);
                accepted += StrictBase64Url.IsValid(text) ? 1 : 0;

                return violation;
            });
        }

        findings.AssertNone(minimum: Iterations);

        // Both outcomes were reached: the property is not vacuous.
        Assert.InRange(accepted, Iterations / 10, Iterations - (Iterations / 10));
    }

    [Fact]
    public void A_mutated_encoding_is_refused_or_canonical()
    {
        string encoded = Base64Url.EncodeToString(Encoding.UTF8.GetBytes("{\"protected\":\"eyJhbGciOiJFUzI1NiJ9\"}"));
        byte[] sample = Encoding.UTF8.GetBytes(encoded);
        MutationFindings findings = new();
        int accepted = 0;

        foreach (Mutation mutation in Mutator.Text(encoded, Seed, Iterations).Concat(Mutator.Base64UrlReencodings(encoded)))
        {
            byte[] mutated = mutation.Apply(sample);
            string text = Encoding.UTF8.GetString(mutated);

            findings.Check(mutation, mutated, () =>
            {
                string? violation = CanonicalWhenAccepted(text);
                accepted += StrictBase64Url.IsValid(text) ? 1 : 0;

                return violation;
            });
        }

        findings.AssertNone(minimum: Iterations);
        Assert.InRange(accepted, 1, Iterations - 1);
    }

    private static string? CanonicalWhenAccepted(string text)
    {
        bool valid = StrictBase64Url.IsValid(text);
        bool decoded = StrictBase64Url.TryDecode(text, out byte[]? bytes);

        if (valid != decoded)
        {
            return $"IsValid said {valid} but TryDecode said {decoded}";
        }

        if (!decoded)
        {
            return null;
        }

        string canonical = Base64Url.EncodeToString(bytes);

        return string.Equals(canonical, text, StringComparison.Ordinal)
            ? null
            : $"accepted '{text}', which is not the canonical spelling '{canonical}' of its bytes";
    }

    private static Mutation Case(int iteration, string kind, byte[] input) => new(Seed, iteration, kind, _ => input);
}
