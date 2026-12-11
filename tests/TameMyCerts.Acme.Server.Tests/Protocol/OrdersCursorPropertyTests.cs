using System.Buffers.Text;
using System.Text;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// Round-trip properties of the orders list cursor (ADR 0089) over seeded random positions and
/// mutated cursors: every position this ACME Server can hold comes back unchanged, and no text a
/// client sends makes reading it throw. Each finding names its seed and iteration.
/// </summary>
public sealed class OrdersCursorPropertyTests
{
    private const int Seed = 1121;
    private const int Iterations = 2000;

    /// <summary>What an Order's identifier is written with, and a dot, which the cursor itself uses as its separator.</summary>
    private const string IdCharacters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";

    [Fact]
    public void Every_position_survives_encoding_and_decoding()
    {
        Random random = new(Seed);
        MutationFindings findings = new();

        for (int iteration = 0; iteration < Iterations; iteration++)
        {
            // The edges of the range now and then, anything inside it otherwise.
            long ticks = random.Next(8) switch
            {
                0 => 0,
                1 => DateTime.MaxValue.Ticks,
                _ => random.NextInt64(0, DateTime.MaxValue.Ticks),
            };

            char[] id = new char[random.Next(1, 40)];

            for (int index = 0; index < id.Length; index++)
            {
                id[index] = IdCharacters[random.Next(IdCharacters.Length)];
            }

            OrdersPosition position = new(new DateTime(ticks, DateTimeKind.Utc), new string(id));
            byte[] input = Encoding.UTF8.GetBytes($"{ticks}.{position.Id}");

            findings.Check(new Mutation(Seed, iteration, "random position", _ => input), input, () =>
            {
                string cursor = OrdersCursor.Encode(position);

                return !OrdersCursor.TryDecode(cursor, out OrdersPosition decoded)
                    ? $"refused its own cursor '{cursor}'"
                    : decoded != position || decoded.CreatedAtUtc.Kind is not DateTimeKind.Utc
                        ? $"read '{cursor}' back as {decoded}"
                        : null;
            });
        }

        findings.AssertNone(minimum: Iterations);
    }

    [Fact]
    public void A_mutated_cursor_throws_nothing_and_what_it_reads_survives_the_round_trip()
    {
        OrdersPosition position = new(new DateTime(2026, 3, 1, 12, 0, 0, 123, DateTimeKind.Utc).AddTicks(4567), "AbCdEfGhIjKlMnOpQrStUvWxYz012345");
        string cursor = OrdersCursor.Encode(position);
        string plain = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(cursor));
        MutationFindings findings = new();
        int read = 0;

        // The cursor as the client holds it, and what it encodes: a change to the base64url text
        // rarely leaves it decodable, so the text inside is mutated too and encoded again, which
        // reaches the reading of the ticks and the identifier.
        foreach (Mutation mutation in Mutator.Text(cursor, Seed, Iterations))
        {
            byte[] mutated = mutation.Apply(Encoding.UTF8.GetBytes(cursor));

            findings.Check(mutation, mutated, () => RoundTripsWhenRead(Encoding.UTF8.GetString(mutated), ref read));
        }

        foreach (Mutation mutation in Mutator.Text(plain, Seed + 1, Iterations))
        {
            byte[] mutated = mutation.Apply(Encoding.UTF8.GetBytes(plain));

            findings.Check(mutation, mutated, () => RoundTripsWhenRead(Base64Url.EncodeToString(mutated), ref read));
        }

        findings.AssertNone(minimum: 2 * Iterations);
        Assert.InRange(read, Iterations / 10, (2 * Iterations) - (Iterations / 10));
    }

    private static string? RoundTripsWhenRead(string cursor, ref int read)
    {
        if (!OrdersCursor.TryDecode(cursor, out OrdersPosition position))
        {
            return null;
        }

        read++;

        return OrdersCursor.TryDecode(OrdersCursor.Encode(position), out OrdersPosition again) && again == position
            ? null
            : $"read '{cursor}' as {position}, whose own cursor does not read back as it";
    }
}
