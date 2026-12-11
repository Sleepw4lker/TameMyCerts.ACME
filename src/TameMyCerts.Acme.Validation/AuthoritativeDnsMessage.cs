using System.Buffers.Binary;
using System.Text;
using DnsClient;
using DnsClient.Protocol;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The two messages of one query to an authoritative name server over TCP (RFC 1035 §4.1, RFC 7766
/// §8): the query written, and the answer read back into a <see cref="DnsAnswer"/>.
/// </summary>
/// <remarks>
/// <para>
/// Written here rather than left to DnsClient.NET because DnsClient.NET keeps every TCP connection
/// it has opened in a pool that lives as long as its client and is never pruned, and the servers
/// asked here are chosen by the zone of whoever ordered the certificate. Each query therefore has
/// a connection of its own, which <see cref="DnsClientResolver"/> closes as soon as the answer is
/// in. Names, with their compression pointers, are still read by DnsClient.NET's reader.
/// </para>
/// <para>
/// Only what Validation reads is read: the header's ID, authority bit and response code, and the
/// A, AAAA, CNAME, NS and TXT records of the answer section. Records of other types are skipped,
/// and the authority and additional sections are not read at all.
/// </para>
/// </remarks>
internal static class AuthoritativeDnsMessage
{
    private const ushort AuthoritativeAnswerFlag = 0x0400;

    private const ushort ResponseCodeMask = 0x000F;

    /// <summary>
    /// The query for the records of one type at a name, preceded by the two-octet length that TCP
    /// puts before every DNS message. A standard query with recursion not desired, so that the
    /// server answers with what it holds itself rather than with what it cached of someone else's
    /// zone (ADR 0007).
    /// </summary>
    /// <param name="id">The query ID, which the answer has to carry back.</param>
    /// <param name="name">The name asked for, with or without the trailing dot.</param>
    /// <param name="type">The record type's code (RFC 1035 §3.2.2).</param>
    /// <exception cref="DnsQueryException">The name is not one that can be written into a query.</exception>
    public static byte[] Query(ushort id, string name, ushort type)
    {
        List<byte> message = [0, 0];
        message.AddRange(BigEndian(id));

        // Flags all clear: a standard query, recursion not desired. One question, no other section.
        message.AddRange([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);

        DnsNameLimits.ThrowIfNotQueryable(name);

        foreach (string label in DnsNameLimits.LabelsOf(name))
        {
            message.Add((byte)label.Length);
            message.AddRange(Encoding.ASCII.GetBytes(label));
        }

        message.Add(0);
        message.AddRange(BigEndian(type));
        message.AddRange(BigEndian((ushort)QueryClass.IN));

        byte[] framed = [.. message];
        BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)(framed.Length - 2));

        return framed;
    }

    /// <summary>The answer to the query with <paramref name="id"/>, without the two-octet length TCP put before it.</summary>
    /// <exception cref="DnsQueryException">The message answers another query, a name in it runs past its end, or a record's data does not match its stated length.</exception>
    /// <exception cref="DnsResponseParseException">The message ends before what it announces.</exception>
    public static DnsAnswer Answer(byte[] message, ushort id)
    {
        var reader = new DnsDatagramReader(new ArraySegment<byte>(message));

        if (reader.ReadUInt16NetworkOrder() != id)
        {
            throw new DnsQueryException(DnsQueryFailure.Unreadable, "The name server's answer carries the ID of another query.");
        }

        ushort flags = reader.ReadUInt16NetworkOrder();
        ushort questions = reader.ReadUInt16NetworkOrder();
        ushort answers = reader.ReadUInt16NetworkOrder();

        // The authority and additional record counts: those sections are not read.
        reader.Advance(4);

        for (int question = 0; question < questions; question++)
        {
            _ = ReadName(reader, static source => source.ReadQuestionQueryString());

            // Type and class.
            reader.Advance(4);
        }

        List<DnsRecord> records = [];

        for (int answer = 0; answer < answers; answer++)
        {
            if (ReadRecord(reader) is { } record)
            {
                records.Add(record);
            }
        }

        return new DnsAnswer(flags & ResponseCodeMask, (flags & AuthoritativeAnswerFlag) != 0, records);
    }

    /// <summary>One resource record (RFC 1035 §4.1.3), or <see langword="null"/> for a type Validation does not read.</summary>
    private static DnsRecord? ReadRecord(DnsDatagramReader reader)
    {
        string owner = ReadName(reader, static source => source.ReadQuestionQueryString());
        var type = (ResourceRecordType)reader.ReadUInt16NetworkOrder();

        // Class and TTL.
        reader.Advance(6);
        int length = reader.ReadUInt16NetworkOrder();
        int start = reader.Index;

        DnsRecord? record = type switch
        {
            ResourceRecordType.A => new DnsRecord(owner, DnsRecordType.A, reader.ReadIPAddress().ToString()),
            ResourceRecordType.AAAA => new DnsRecord(owner, DnsRecordType.Aaaa, reader.ReadIPv6Address().ToString()),
            ResourceRecordType.CNAME => new DnsRecord(owner, DnsRecordType.Cname, ReadName(reader, static source => source.ReadDnsName())),
            ResourceRecordType.NS => new DnsRecord(owner, DnsRecordType.Ns, ReadName(reader, static source => source.ReadDnsName())),
            ResourceRecordType.TXT => new DnsRecord(owner, DnsRecordType.Txt, ReadText(reader, start + length)),
            _ => Skip(reader, length),
        };

        if (reader.Index != start + length)
        {
            throw new DnsQueryException(DnsQueryFailure.Unreadable, $"A {type} record in the name server's answer does not match the {length} octets it announces.");
        }

        return record;
    }

    /// <summary>
    /// A name read by DnsClient.NET's reader, which throws an <see cref="ArgumentException"/> rather
    /// than a <see cref="DnsResponseParseException"/> for a label, or a compression pointer's target,
    /// that runs past the end of the message. Caught only around that read, so that
    /// an <see cref="ArgumentException"/> of this class's own still surfaces as the bug it is.
    /// </summary>
    private static string ReadName(DnsDatagramReader reader, Func<DnsDatagramReader, DnsString> read)
    {
        try
        {
            return read(reader).Value;
        }
        catch (ArgumentException exception)
        {
            throw new DnsQueryException(DnsQueryFailure.Unreadable, "A name in the name server's answer runs past the end of the message.", exception);
        }
    }

    /// <summary>
    /// A TXT record's character-strings joined into one value, as RFC 7208 §3.3 joins them and as a
    /// DNS administrator has to split anything longer than 255 octets.
    /// </summary>
    private static string ReadText(DnsDatagramReader reader, int end)
    {
        StringBuilder text = new();

        while (reader.Index < end)
        {
            byte length = reader.ReadByte();
            text.Append(DnsDatagramReader.ReadUTF8String(reader.ReadBytes(length)));
        }

        return text.ToString();
    }

    private static DnsRecord? Skip(DnsDatagramReader reader, int length)
    {
        reader.Advance(length);

        return null;
    }

    private static byte[] BigEndian(ushort value)
    {
        byte[] octets = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(octets, value);

        return octets;
    }
}
