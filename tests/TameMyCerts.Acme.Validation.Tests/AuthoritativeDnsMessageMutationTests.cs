using System.Diagnostics;
using DnsClient;
using TameMyCerts.Acme.Tests;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Seeded mutations of the answers an authoritative name server sends, which the zone of whoever
/// ordered the certificate chooses: valid TXT, CNAME, NS, A and AAAA answers with compressed names,
/// changed byte by byte, cut short at every length and with their length fields corrupted, and
/// messages built around compression pointers (RFC 1035 §4.1.4). Reading one either returns or
/// throws one of the two exceptions <see cref="DnsClientResolver"/> turns into a failed query, in
/// bounded time, and never hands on a name longer than 255 octets as one to ask for.
/// </summary>
public sealed class AuthoritativeDnsMessageMutationTests
{
    /// <summary>
    /// Far above what reading one message of at most 64 KiB takes even on a host whose CPU many test
    /// processes share (1 s was crossed there, #1559), and still crossed by a reader that loops or
    /// walks a pointer chain once per link of it, which does not end at all.
    /// </summary>
    private static readonly TimeSpan s_ceiling = TimeSpan.FromSeconds(10);

    public static TheoryData<string> Samples => [.. DnsMessages.SampleNames];

    [Theory]
    [MemberData(nameof(Samples))]
    public void A_mutated_answer_is_read_or_refused_as_unreadable_in_bounded_time(string name)
    {
        DnsSample sample = DnsMessages.Sample(name);
        int seed = 11180 + DnsMessages.SampleNames.ToList().IndexOf(name);
        MutationFindings findings = new();
        int read = 0;

        IEnumerable<Mutation> mutations = Mutator.Bytes(sample.Message, seed, 600)
            .Concat(Mutator.Truncations(sample.Message, sample.Message.Length))
            .Concat(DnsMessages.LengthFields(sample, seed + 100, 300));

        foreach (Mutation mutation in mutations)
        {
            byte[] mutated = mutation.Apply(sample.Message);

            findings.Check(mutation, mutated, () => Judge(mutated, ref read));
        }

        findings.AssertNone(minimum: 900 + sample.Message.Length);

        // Mutations that leave the answer readable show the run reached the reading of records,
        // not only the refusal of a broken header.
        Assert.True(read >= 50, $"Only {read} mutated answers were read; the mutations barely reach the records.");
    }

    [Fact]
    public void An_answer_built_around_compression_pointers_is_read_or_refused_as_unreadable_in_bounded_time()
    {
        byte[] sample = DnsMessages.Sample("TXT").Message;
        MutationFindings findings = new();
        int read = 0;

        foreach (Mutation mutation in DnsMessages.PointerChains())
        {
            byte[] mutated = mutation.Apply(sample);

            findings.Check(mutation, mutated, () => Judge(mutated, ref read));
        }

        findings.AssertNone(minimum: 100);

        // The short backward chains and the names within 255 octets are valid compression.
        Assert.True(read >= 10, $"Only {read} pointer shapes were read; the valid ones are refused too.");
    }

    [Theory]
    [InlineData(3, 29)]
    [InlineData(4, 0)]
    [InlineData(16, 0)]
    public void A_CNAME_target_longer_than_255_octets_through_pointers_is_never_a_name_to_ask_for(int labels, int last)
    {
        // RFC 1035 §2.3.4 limits a name to 255 octets, but nothing stops pointers from chaining
        // labels into a longer one; the CNAME would then be followed to a name no query can carry.
        Mutation mutation = DnsMessages.PointerChains()
            .Single(candidate => candidate.Kind == $"name of {34 + (labels * 64) + (last > 0 ? last + 1 : 0)} octets through {labels} pointers as a CNAME target");
        byte[] message = mutation.Apply(DnsMessages.Sample("TXT").Message);

        Exception? thrown = Record.Exception(() =>
        {
            DnsRecord target = Assert.Single(AuthoritativeDnsMessage.Answer(message, DnsMessages.Id).Records);
            AuthoritativeDnsMessage.Query(DnsMessages.Id, target.Value, 16);
        });

        Assert.True(
            thrown is DnsResponseParseException or DnsQueryException { Failure: DnsQueryFailure.Unreadable or DnsQueryFailure.NotQueryable },
            $"{thrown?.GetType().FullName ?? "no exception"}: {thrown?.Message}");
    }

    /// <summary>What is wrong with how the mutated answer was read, or null when nothing is.</summary>
    private static string? Judge(byte[] mutated, ref int read)
    {
        var watch = Stopwatch.StartNew();
        DnsAnswer answer;

        try
        {
            answer = AuthoritativeDnsMessage.Answer(mutated, DnsMessages.Id);
        }
        catch (DnsQueryException exception) when (exception.Failure is DnsQueryFailure.Unreadable)
        {
            return Slow(watch);
        }
        catch (DnsResponseParseException)
        {
            return Slow(watch);
        }

        read++;

        return Slow(watch) ?? answer.Records
            .Where(record => record.Type is DnsRecordType.Cname or DnsRecordType.Ns)
            .Select(record => Askable(record.Value))
            .FirstOrDefault(violation => violation is not null);
    }

    private static string? Slow(Stopwatch watch) =>
        watch.Elapsed > s_ceiling ? $"took {watch.Elapsed.TotalMilliseconds:0} ms, more than the {s_ceiling.TotalMilliseconds:0} ms ceiling" : null;

    /// <summary>A CNAME target or a name server's name is either refused as not queryable or written into a query of at most 255 octets of name.</summary>
    private static string? Askable(string name)
    {
        byte[] query;

        try
        {
            query = AuthoritativeDnsMessage.Query(DnsMessages.Id, name, 16);
        }
        catch (DnsQueryException exception) when (exception.Failure is DnsQueryFailure.NotQueryable)
        {
            return null;
        }

        // The TCP length, the header, and the type and class after the name.
        int octets = query.Length - 2 - 12 - 4;

        return octets > DnsNameLimits.MaximumNameLength ? $"would ask for a name of {octets} octets" : null;
    }
}
