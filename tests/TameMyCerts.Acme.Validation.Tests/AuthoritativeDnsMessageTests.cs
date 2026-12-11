using System.Buffers.Binary;
using System.Text;
using DnsClient;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The messages of one query to an authoritative name server, written and read without a
/// connection: the query as RFC 1035 lays it out with recursion not desired, and the answer read
/// into what Validation looks at. The answers here are written byte by byte, as a server would.
/// </summary>
public sealed class AuthoritativeDnsMessageTests
{
    private const ushort Id = 0xBEEF;

    [Fact]
    public void Writes_a_standard_query_without_recursion_desired_after_the_length_TCP_puts_before_it()
    {
        // ADR 0007: a server that is also a recursive resolver, which every domain controller is,
        // would otherwise chase a CNAME out of its zone and answer from its cache.
        byte[] query = AuthoritativeDnsMessage.Query(Id, "_acme-challenge.Example.test.", 16);

        byte[] expected =
        [
            0x00, 0x2E,
            0xBE, 0xEF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            15, .. "_acme-challenge"u8, 7, .. "Example"u8, 4, .. "test"u8, 0,
            0x00, 0x10, 0x00, 0x01,
        ];
        Assert.Equal(expected, query);
    }

    [Theory]
    [InlineData("_acme-challenge..example.test")]
    [InlineData("_acme-challenge.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.test")]
    public void Refuses_a_name_with_an_empty_label_or_one_longer_than_63_octets(string name)
    {
        DnsQueryException exception = Assert.Throws<DnsQueryException>(() => AuthoritativeDnsMessage.Query(Id, name, 16));

        Assert.Contains("a label is empty or longer than 63 octets", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Refuses_a_name_longer_than_255_octets()
    {
        string label = new('a', 63);
        string name = $"{label}.{label}.{label}.{label}";

        DnsQueryException exception = Assert.Throws<DnsQueryException>(() => AuthoritativeDnsMessage.Query(Id, name, 16));

        Assert.Contains("longer than 255 octets", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Refuses_a_CNAME_target_the_reader_wrote_with_escapes_rather_than_asking_for_the_escape_text()
    {
        // Four octets of 0xFF read back as \255\255\255\255: sixteen characters that are not the name.
        byte[] message = new Answer(0x84, 0x00).With(5, [4, 0xFF, 0xFF, 0xFF, 0xFF, 0]).Build();
        string target = Assert.Single(AuthoritativeDnsMessage.Answer(message, Id).Records).Value;

        DnsQueryException exception = Assert.Throws<DnsQueryException>(() => AuthoritativeDnsMessage.Query(Id, target, 16));

        Assert.Contains("a label holds a character other than", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0x84, 0x00, true, 0)]
    [InlineData(0x80, 0x00, false, 0)]
    [InlineData(0x84, 0x03, true, 3)]
    [InlineData(0x80, 0x05, false, 5)]
    public void Reads_the_authority_bit_and_the_response_code(byte high, byte low, bool authoritative, int responseCode)
    {
        byte[] message = new Answer(high, low).Build();

        DnsAnswer answer = AuthoritativeDnsMessage.Answer(message, Id);

        Assert.Equal(authoritative, answer.Authoritative);
        Assert.Equal(responseCode, answer.ResponseCode);
        Assert.Empty(answer.Records);
    }

    [Fact]
    public void Reads_the_records_Validation_looks_at_and_skips_the_rest()
    {
        Answer built = new Answer(0x84, 0x00)
            .With(1, [192, 0, 2, 53])
            .With(28, [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53])
            .With(6, [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18])
            .With(5, [6, .. "target"u8, 0xC0, Answer.QuestionNameOffset + 16])
            .With(2, [3, .. "ns1"u8, 0xC0, Answer.QuestionNameOffset + 16])
            .With(16, [5, .. "first"u8, 0, 5, .. "-half"u8]);

        DnsAnswer answer = AuthoritativeDnsMessage.Answer(built.Build(), Id);

        Assert.Equal(
            [
                new DnsRecord(Answer.Owner, DnsRecordType.A, "192.0.2.53"),
                new DnsRecord(Answer.Owner, DnsRecordType.Aaaa, "2001:db8::53"),
                new DnsRecord(Answer.Owner, DnsRecordType.Cname, "target.example.test."),
                new DnsRecord(Answer.Owner, DnsRecordType.Ns, "ns1.example.test."),
                new DnsRecord(Answer.Owner, DnsRecordType.Txt, "first-half"),
            ],
            answer.Records);
    }

    [Fact]
    public void Reads_an_answer_that_repeats_no_question()
    {
        byte[] message = new Answer(0x84, 0x00) { Questions = 0 }
            .With(16, [4, .. "only"u8])
            .With(5, [6, .. "target"u8, 0xC0, Answer.QuestionNameOffset + 16])
            .Build();

        DnsAnswer answer = AuthoritativeDnsMessage.Answer(message, Id);

        Assert.Equal(
            [
                new DnsRecord(Answer.Owner, DnsRecordType.Txt, "only"),
                new DnsRecord(Answer.Owner, DnsRecordType.Cname, "target.example.test."),
            ],
            answer.Records);
    }

    [Fact]
    public void Refuses_an_answer_to_another_query()
    {
        byte[] message = new Answer(0x84, 0x00).Build();

        DnsQueryException exception = Assert.Throws<DnsQueryException>(() => AuthoritativeDnsMessage.Answer(message, Id + 1));

        Assert.Contains("ID of another query", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1, new byte[] { 192, 0, 2, 53, 0 })]
    [InlineData(16, new byte[] { 3, (byte)'a', (byte)'b' })]
    public void Refuses_a_record_whose_data_does_not_match_its_stated_length(ushort type, byte[] data)
    {
        // An A record is four octets; a TXT character-string may not reach past its record's end,
        // into the record that follows.
        byte[] message = new Answer(0x84, 0x00).With(type, data).With(16, [4, .. "next"u8]).Build();

        DnsQueryException exception = Assert.Throws<DnsQueryException>(() => AuthoritativeDnsMessage.Answer(message, Id));

        Assert.Contains($"match the {data.Length} octets it announces", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Refuses_a_name_whose_compression_pointer_leads_past_the_end_of_the_answer()
    {
        // A CNAME whose target is a pointer to an offset the message does not reach.
        byte[] message = new Answer(0x84, 0x00).With(5, [0xC0, 0xFF]).Build();

        DnsQueryException exception = Assert.Throws<DnsQueryException>(() => AuthoritativeDnsMessage.Answer(message, Id));

        Assert.Equal(DnsQueryFailure.Unreadable, exception.Failure);
        Assert.Equal("A name in the name server's answer runs past the end of the message.", exception.Message);
    }

    [Fact]
    public void Throws_the_reader_s_parse_exception_for_a_message_cut_short()
    {
        byte[] message = new Answer(0x84, 0x00).With(1, [192, 0, 2, 53]).Build()[..^2];

        Assert.Throws<DnsResponseParseException>(() => AuthoritativeDnsMessage.Answer(message, Id));
    }

    /// <summary>An answer to a TXT query for <see cref="Owner"/>: the header, the question, and the records added, each at the question's name.</summary>
    private sealed class Answer(byte high, byte low)
    {
        public const string Owner = "_acme-challenge.example.test.";

        /// <summary>Where the question's name starts: right after the header.</summary>
        public const byte QuestionNameOffset = 12;

        private readonly List<(ushort Type, byte[] Data)> _records = [];

        public ushort Questions { get; init; } = 1;

        public Answer With(ushort type, byte[] data)
        {
            _records.Add((type, data));

            return this;
        }

        public byte[] Build()
        {
            List<byte> message = [0xBE, 0xEF, high, low];
            message.AddRange(BigEndian(Questions));
            message.AddRange(BigEndian((ushort)_records.Count));
            message.AddRange([0, 0, 0, 0]);

            if (Questions is 1)
            {
                message.AddRange(Name());
                message.AddRange([0x00, 0x10, 0x00, 0x01]);
            }

            foreach ((ushort type, byte[] data) in _records)
            {
                // A pointer to the question's name, or without one the name in full, which then
                // starts where the question's would have; the type, IN, a TTL of 60, and the data.
                message.AddRange(Questions is 1 ? [0xC0, QuestionNameOffset] : Name());
                message.AddRange(BigEndian(type));
                message.AddRange([0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
                message.AddRange(BigEndian((ushort)data.Length));
                message.AddRange(data);
            }

            return [.. message];
        }

        private static List<byte> Name()
        {
            List<byte> name = [];

            foreach (string label in Owner.TrimEnd('.').Split('.'))
            {
                name.Add((byte)label.Length);
                name.AddRange(Encoding.ASCII.GetBytes(label));
            }

            name.Add(0);

            return name;
        }

        private static byte[] BigEndian(ushort value)
        {
            byte[] bytes = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(bytes, value);

            return bytes;
        }
    }

    [Fact]
    public void Joins_character_strings_of_no_octets_and_of_255_octets_the_most_one_holds()
    {
        string full = new('a', 255);

        byte[] message = new Answer(0x84, 0x00)
            .With(16, [0, 255, .. Encoding.ASCII.GetBytes(full), 0, 3, .. "end"u8])
            .With(16, [])
            .Build();

        DnsAnswer answer = AuthoritativeDnsMessage.Answer(message, Id);

        Assert.Equal(
            [
                new DnsRecord(Answer.Owner, DnsRecordType.Txt, full + "end"),
                new DnsRecord(Answer.Owner, DnsRecordType.Txt, string.Empty),
            ],
            answer.Records);
    }

    [Fact]
    public void Joins_a_digest_split_in_two_keeping_the_whitespace_at_the_ends_of_its_strings()
    {
        // dns-01 compares the value exactly (RFC 8555 §8.4), so the reader adds nothing between the
        // strings and takes nothing from their ends.
        byte[] message = new Answer(0x84, 0x00)
            .With(16, [21, .. " TE62WnpqR21LPRjrGTvL"u8, 24, .. "mWiKyMocKenoifglA-8flAw\t"u8])
            .Build();

        DnsAnswer answer = AuthoritativeDnsMessage.Answer(message, Id);

        Assert.Equal(
            [new DnsRecord(Answer.Owner, DnsRecordType.Txt, " TE62WnpqR21LPRjrGTvLmWiKyMocKenoifglA-8flAw\t")],
            answer.Records);
    }
}
