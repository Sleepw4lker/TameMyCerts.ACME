using System.Buffers.Binary;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Self-tests of <see cref="DnsMessages"/>, which the DNS mutation suites otherwise trust only
/// through their minimum counts: every sample is an answer the reader takes, its table of length
/// fields says where they are and what they hold, and a seed gives the same corrupted fields every
/// time, each changing that field and nothing else.
/// </summary>
public sealed class DnsMessagesTests
{
    public static TheoryData<string> Samples => [.. DnsMessages.SampleNames];

    [Theory]
    [MemberData(nameof(Samples))]
    public void Every_sample_is_read_and_its_length_fields_hold_what_the_table_says(string name)
    {
        DnsSample sample = DnsMessages.Sample(name);

        _ = AuthoritativeDnsMessage.Answer(sample.Message, DnsMessages.Id);

        Assert.NotEmpty(sample.LengthFields);
        Assert.All(sample.LengthFields, field => Assert.Equal(
            field.Value,
            field.Width is 2 ? BinaryPrimitives.ReadUInt16BigEndian(sample.Message.AsSpan(field.Offset)) : sample.Message[field.Offset]));
    }

    [Theory]
    [MemberData(nameof(Samples))]
    public void LengthFields_gives_the_same_mutations_for_a_seed_each_changing_only_the_field_it_names(string name)
    {
        DnsSample sample = DnsMessages.Sample(name);
        Mutation[] first = [.. DnsMessages.LengthFields(sample, 5, 100, MutationRun.Fast)];
        Mutation[] second = [.. DnsMessages.LengthFields(sample, 5, 100, MutationRun.Fast)];

        Assert.Equal(first.Select(mutation => mutation.Kind), second.Select(mutation => mutation.Kind));
        Assert.NotEqual(first.Select(mutation => mutation.Kind), DnsMessages.LengthFields(sample, 6, 100, MutationRun.Fast).Select(mutation => mutation.Kind));

        foreach (Mutation mutation in first)
        {
            DnsLengthField field = sample.LengthFields.Single(field => mutation.Kind.StartsWith($"{field.Name} at offset {field.Offset} ", StringComparison.Ordinal));
            byte[] mutated = mutation.Apply(sample.Message);

            Assert.Equal(Convert.ToHexString(sample.Message[..field.Offset]), Convert.ToHexString(mutated[..field.Offset]));
            Assert.Equal(Convert.ToHexString(sample.Message[(field.Offset + field.Width)..]), Convert.ToHexString(mutated[(field.Offset + field.Width)..]));
            Assert.Equal(sample.Message.Length, mutated.Length);
        }
    }
}
