using System.Net;
using System.Net.Sockets;
using System.Text;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Domain.Tests.Orders;

/// <summary>
/// Round-trip properties of reading an Identifier, over seeded random and mutated names: the
/// spelling it is held in reads back as itself, an IP Identifier is the address the client sent,
/// and nothing a client sends makes reading it throw. Each finding names its seed and iteration.
/// </summary>
public sealed class IdentifierPropertyTests
{
    private const int Seed = 1121;
    private const int Iterations = 2000;

    /// <summary>What a DNS name is written with, in both cases, and a few characters it is not.</summary>
    private const string NameCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.*_ :é";

    private static readonly string[] s_samples =
    [
        "WWW.Example.TEST",
        "*.xn--bcher-kva.example",
        "1.2.0.192.in-addr.arpa",
        "192.0.2.10",
        "2001:DB8:0:0::1",
        "::ffff:192.0.2.10",
    ];

    [Fact]
    public void Every_random_name_accepted_reads_back_as_itself_whatever_its_case()
    {
        Random random = new(Seed);
        MutationFindings findings = new();
        int accepted = 0;

        for (int iteration = 0; iteration < Iterations; iteration++)
        {
            string name = RandomName(random);
            byte[] input = Encoding.UTF8.GetBytes(name);

            findings.Check(new Mutation(Seed, iteration, "random name", _ => input), input, () =>
            {
                IdentifierParseResult result = Identifier.Parse("dns", name);

                if (result.Identifier is not Identifier identifier)
                {
                    return null;
                }

                accepted++;

                // A name is accepted only in ASCII, so lowering it the invariant way is lowering A-Z.
                string lowered = name.ToLowerInvariant();

                return !string.Equals(identifier.Value, lowered, StringComparison.Ordinal)
                    ? $"held '{name}' as '{identifier.Value}'"
                    : Identifier.Parse("dns", name.ToUpperInvariant()).Identifier != identifier
                        ? "read the name in uppercase as another Identifier"
                        : ReadsBackAsItself(identifier);
            });
        }

        findings.AssertNone(minimum: Iterations);
        Assert.InRange(accepted, Iterations / 10, Iterations - (Iterations / 10));
    }

    [Fact]
    public void Every_random_address_is_held_in_canonical_form_and_is_the_address_sent()
    {
        Random random = new(Seed);
        MutationFindings findings = new();
        int accepted = 0;

        for (int iteration = 0; iteration < Iterations; iteration++)
        {
            byte[] octets = new byte[random.Next(2) is 0 ? 4 : 16];
            random.NextBytes(octets);

            // Runs of zero groups now and then, so that '::' has somewhere to stand.
            if (octets.Length is 16 && random.Next(2) is 0)
            {
                int start = random.Next(0, 8) * 2;
                Array.Clear(octets, start, Math.Min(random.Next(1, 5) * 2, octets.Length - start));
                Array.Clear(octets, 0, Math.Min(octets.Length, random.Next(3) is 0 ? 10 : 0));
            }

            IPAddress address = new(octets);
            string value = Spell(address, random.Next(3));
            byte[] input = Encoding.UTF8.GetBytes(value);

            findings.Check(new Mutation(Seed, iteration, "random address", _ => input), input, () =>
            {
                IdentifierParseResult result = Identifier.Parse("ip", value);

                if (result.Identifier is not Identifier identifier)
                {
                    return address.IsIPv4MappedToIPv6 ? null : $"refused '{value}': {result.Detail}";
                }

                accepted++;

                return address.IsIPv4MappedToIPv6
                    ? $"accepted the IPv4-mapped '{value}' as {identifier}"
                    : !IPAddress.Parse(identifier.Value).Equals(address)
                        ? $"held '{value}' as another address, '{identifier.Value}'"
                        : ReadsBackAsItself(identifier);
            });
        }

        findings.AssertNone(minimum: Iterations);
        Assert.InRange(accepted, Iterations / 2, Iterations);
    }

    [Fact]
    public void A_mutated_name_throws_nothing_and_what_is_accepted_reads_back_as_itself()
    {
        MutationFindings findings = new();
        int accepted = 0;

        for (int index = 0; index < s_samples.Length; index++)
        {
            string sample = s_samples[index];
            byte[] bytes = Encoding.UTF8.GetBytes(sample);

            foreach (Mutation mutation in Mutator.Text(sample, Seed + index, Iterations / 4))
            {
                byte[] mutated = mutation.Apply(bytes);
                string text = Encoding.UTF8.GetString(mutated);

                findings.Check(mutation, mutated, () =>
                {
                    foreach (string type in (string[])["dns", "ip"])
                    {
                        if (Identifier.Parse(type, text).Identifier is not Identifier identifier)
                        {
                            continue;
                        }

                        accepted++;

                        if (ReadsBackAsItself(identifier) is string violation)
                        {
                            return $"as '{type}': {violation}";
                        }

                        if (identifier.Type is IdentifierType.Ip
                            && !IPAddress.Parse(identifier.Value).Equals(IPAddress.Parse(text)))
                        {
                            return $"held '{text}' as another address, '{identifier.Value}'";
                        }
                    }

                    return null;
                });
            }
        }

        findings.AssertNone(minimum: s_samples.Length * (Iterations / 4));
        Assert.InRange(accepted, Iterations / 10, s_samples.Length * Iterations);
    }

    /// <summary>The Identifier read again from its own type and value is the same Identifier: normalising it twice changes nothing.</summary>
    private static string? ReadsBackAsItself(Identifier identifier)
    {
        IdentifierParseResult again = Identifier.Parse(identifier.TypeName, identifier.Value);

        if (again.Identifier != identifier)
        {
            return $"{identifier} reads back as {again.Identifier?.ToString() ?? again.Detail}";
        }

        return identifier.Type is IdentifierType.Ip
            && IPAddress.Parse(identifier.Value).ToString() != identifier.Value
            ? $"{identifier} is not in the form the platform prints the address in"
            : null;
    }

    private static string RandomName(Random random)
    {
        StringBuilder name = new();
        int labels = random.Next(1, 5);

        if (random.Next(5) is 0)
        {
            name.Append("*.");
        }

        for (int label = 0; label < labels; label++)
        {
            if (label > 0)
            {
                name.Append('.');
            }

            if (random.Next(6) is 0)
            {
                name.Append("xn--");
            }

            int length = random.Next(1, 12);

            for (int index = 0; index < length; index++)
            {
                // Mostly letters and digits, so that a fair share of the names is accepted at all.
                name.Append(NameCharacters[random.Next(random.Next(8) is 0 ? NameCharacters.Length : 62)]);
            }
        }

        return name.ToString();
    }

    /// <summary>The address as the platform prints it, in uppercase, or (IPv6 only) as eight full groups.</summary>
    private static string Spell(IPAddress address, int choice)
    {
        if (address.AddressFamily is AddressFamily.InterNetwork || choice is 0)
        {
            return address.ToString();
        }

        if (choice is 1)
        {
            return address.ToString().ToUpperInvariant();
        }

        byte[] octets = address.GetAddressBytes();

        return string.Join(':', Enumerable.Range(0, 8).Select(group => $"{octets[group * 2]:x2}{octets[(group * 2) + 1]:x2}"));
    }
}
