using System.Buffers.Binary;
using System.Text;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Known-good DNS answers as an authoritative name server writes them (RFC 1035 §4.1), with their
/// names compressed and with where every length field sits, and the seeded and fixed mutations
/// that only a DNS message has: corrupted length fields (the section counts, RDLENGTH, label and
/// character-string lengths) and compression pointers chained (RFC 1035 §4.1.4) far back, into
/// the header, in loops, forward, and into names longer than the 255 octets a name may have.
/// </summary>
/// <remarks>
/// Written with nothing but the base class library, beside <see cref="Mutator"/>, which it does not
/// change. Every message answers the query with <see cref="Id"/> for <see cref="QueryName"/>.
/// </remarks>
public static class DnsMessages
{
    /// <summary>The ID every sample carries in its header.</summary>
    public const ushort Id = 0xBEEF;

    /// <summary>The name every sample's question asks for, and that its records are owned by or point into.</summary>
    public const string QueryName = "_acme-challenge.www.example.test";

    /// <summary>Where the question's name starts: right after the 12-octet header.</summary>
    private const int QuestionName = 12;

    /// <summary>Where <c>example.test</c> starts, inside the question's name.</summary>
    private const int ZoneName = QuestionName + 16 + 4;

    /// <summary>How many octets the question's name takes, its root label included.</summary>
    private const int QuestionNameOctets = 16 + 4 + 8 + 5 + 1;

    /// <summary>Values for a two-octet count or RDLENGTH: one off, none, the sign bit, the most.</summary>
    private static readonly Func<int, int>[] s_wideValues =
    [
        value => value + 1,
        value => value - 1,
        _ => 0,
        _ => 1,
        value => value * 2,
        _ => 0x7FFF,
        _ => 0x8000,
        _ => 0xFFFF,
    ];

    /// <summary>Values for a one-octet length: one off, none, the longest label, the reserved label types, a pointer's first octet.</summary>
    private static readonly Func<int, int>[] s_narrowValues =
    [
        value => value + 1,
        value => value - 1,
        _ => 0,
        _ => 63,
        _ => 0x40,
        _ => 0x7F,
        _ => 0x80,
        _ => 0xBF,
        _ => 0xC0,
        _ => 0xFF,
    ];

    /// <summary>The names of the samples <see cref="Sample"/> builds.</summary>
    public static IReadOnlyList<string> SampleNames { get; } = ["TXT", "CNAME", "NS", "A", "AAAA", "mixed"];

    /// <summary>
    /// A valid answer of one kind: two records of the type named, the second's owner a pointer
    /// to a name that itself ends in a pointer; or, for <c>mixed</c>, a CNAME whose target the A
    /// and AAAA records are owned by, an NS and a TXT record. Every name after the question's is
    /// compressed.
    /// </summary>
    public static DnsSample Sample(string name)
    {
        Writer writer = Header(name is "mixed" ? 5 : 2);

        switch (name)
        {
            case "TXT":
                writer.Record(QuestionName, 16, data => data.CharacterStrings("first", "-half"));
                writer.Record(QuestionName, 16, data => data.CharacterStrings("second"));
                break;
            case "CNAME":
                int target = writer.Record(QuestionName, 5, data => data.Name("target", ZoneName));
                writer.Record(target, 5, data => data.Name("next", target));
                break;
            case "NS":
                int server = writer.Record(ZoneName, 2, data => data.Name("ns1", ZoneName));
                writer.Record(ZoneName, 2, data => data.Name("ns2", server));
                break;
            case "A":
                int host = writer.RecordNamed("host", ZoneName, 1, data => data.Raw(192, 0, 2, 53));
                writer.Record(host, 1, data => data.Raw(198, 51, 100, 7));
                break;
            case "AAAA":
                int six = writer.RecordNamed("host", ZoneName, 28, data => data.Raw(0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53));
                writer.Record(six, 28, data => data.Raw(0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x54));
                break;
            case "mixed":
                int canonical = writer.Record(QuestionName, 5, data => data.Name("target", ZoneName));
                writer.Record(canonical, 1, data => data.Raw(192, 0, 2, 53));
                writer.Record(canonical, 28, data => data.Raw(0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53));
                writer.Record(ZoneName, 2, data => data.Name("ns1", ZoneName));
                writer.Record(QuestionName, 16, data => data.CharacterStrings("value"));
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(name), name, "Not a sample DnsMessages builds.");
        }

        return writer.Build(name);
    }

    /// <summary>
    /// One length field of the sample, chosen at random, set to a value one off, zero, the sign bit,
    /// the most it holds, a reserved label type or the first octet of a compression pointer.
    /// </summary>
    /// <param name="sample">The known-good answer.</param>
    /// <param name="seed">The seed, in round 0.</param>
    /// <param name="count">How many mutations the fast suite makes.</param>
    /// <param name="run">How far to go; <see cref="MutationRun.Current"/> when null.</param>
    public static IEnumerable<Mutation> LengthFields(DnsSample sample, int seed, int count, MutationRun? run = null) =>
        (run ?? MutationRun.Current).Expand(seed, count, (roundSeed, roundCount) => LengthFieldsOf(sample, roundSeed, roundCount));

    private static IEnumerable<Mutation> LengthFieldsOf(DnsSample sample, int seed, int count)
    {
        Random random = new(seed);

        for (int iteration = 0; iteration < count; iteration++)
        {
            DnsLengthField field = sample.LengthFields[random.Next(sample.LengthFields.Count)];
            Func<int, int>[] values = field.Width is 2 ? s_wideValues : s_narrowValues;
            int mask = field.Width is 2 ? 0xFFFF : 0xFF;
            int value = values[random.Next(values.Length)](field.Value) & mask;

            yield return new Mutation(
                seed,
                iteration,
                $"{field.Name} at offset {field.Offset} ({field.Value}) set to {value}",
                bytes => WriteField(bytes, field, value));
        }
    }

    /// <summary>
    /// Messages built around compression pointers rather than edited from a sample: long backward
    /// chains, chains into the header and into the middle of a label, loops, forward pointers, and
    /// names of 255 octets and more assembled through pointers, both as an owner name and as a CNAME
    /// target. Each keeps the ID of the sample it is applied to. Not random; the seed is 0.
    /// </summary>
    public static IEnumerable<Mutation> PointerChains()
    {
        List<(string Kind, Func<byte[]> Build)> shapes = [];

        foreach (int depth in (int[])[1, 2, 10, 50, 100, 127, 128, 255, 256, 1000, 8000])
        {
            shapes.Add(($"backward chain of {depth} pointers as the owner name", () => BackwardChain(depth, 12, asTarget: false)));
            shapes.Add(($"backward chain of {depth} pointers as a CNAME target", () => BackwardChain(depth, 12, asTarget: true)));
        }

        for (int offset = 0; offset < QuestionName; offset++)
        {
            int into = offset;
            shapes.Add(($"owner name pointing into the header at {into}", () => BackwardChain(1, into, asTarget: false)));
            shapes.Add(($"chain of 20 pointers ending in the header at {into}", () => BackwardChain(20, into, asTarget: true)));
        }

        for (int offset = QuestionName + 1; offset < QuestionName + QuestionNameOctets; offset++)
        {
            int into = offset;
            shapes.Add(($"owner name pointing into the question's name at {into}", () => BackwardChain(1, into, asTarget: false)));
        }

        foreach (int ring in (int[])[1, 2, 3, 100, 1000])
        {
            shapes.Add(($"loop of {ring} pointers as the owner name", () => Loop(ring, asTarget: false)));
            shapes.Add(($"loop of {ring} pointers as a CNAME target", () => Loop(ring, asTarget: true)));
        }

        foreach (int depth in (int[])[1, 10, 1000])
        {
            shapes.Add(($"forward chain of {depth} pointers as the question's name", () => ForwardChain(depth)));
        }

        // The question's name is 34 octets; each 63-octet label with its length octet adds 64.
        foreach ((int labels, int last) in ((int, int)[])[(3, 0), (3, 28), (3, 29), (4, 0), (5, 0), (16, 0), (100, 0), (240, 0)])
        {
            int octets = QuestionNameOctets + (labels * 64) + (last > 0 ? last + 1 : 0);
            shapes.Add(($"name of {octets} octets through {labels} pointers as the owner name", () => LongName(labels, last, asTarget: false)));
            shapes.Add(($"name of {octets} octets through {labels} pointers as a CNAME target", () => LongName(labels, last, asTarget: true)));
        }

        for (int iteration = 0; iteration < shapes.Count; iteration++)
        {
            (string kind, Func<byte[]> build) = shapes[iteration];

            yield return new Mutation(0, iteration, kind, bytes => WithIdOf(bytes, build()));
        }
    }

    /// <summary>
    /// <paramref name="depth"/> pointers, the first to <paramref name="into"/>, each later one to the
    /// one before it; one record whose owner name, or whose CNAME target, is a pointer to the last.
    /// </summary>
    private static byte[] BackwardChain(int depth, int into, bool asTarget) => Chained(asTarget, data =>
    {
        int previous = into;

        for (int link = 0; link < depth; link++)
        {
            int at = data.Position;
            data.Pointer(previous);
            previous = at;
        }

        return previous;
    });

    /// <summary><paramref name="ring"/> pointers, each to the next and the last to the first.</summary>
    private static byte[] Loop(int ring, bool asTarget) => Chained(asTarget, data =>
    {
        int first = data.Position;

        for (int link = 1; link < ring; link++)
        {
            data.Pointer(first + (link * 2));
        }

        data.Pointer(first);

        return first;
    });

    /// <summary>
    /// A question whose name is a pointer forward to the first of <paramref name="depth"/> pointers
    /// that each point to the next, the last to a name written in full.
    /// </summary>
    private static byte[] ForwardChain(int depth)
    {
        Writer writer = Header(0, question: false);
        writer.Pointer(QuestionName + 2 + 4);
        writer.Raw(0x00, 0x10, 0x00, 0x01);

        for (int link = 1; link <= depth; link++)
        {
            writer.Pointer(writer.Position + 2);
        }

        writer.Name("forward", -1);

        return writer.Build("forward").Message;
    }

    /// <summary>
    /// <paramref name="labels"/> labels of 63 octets, each followed by a pointer to the one before it
    /// and the first by one to the question's name; and, when <paramref name="last"/> is not zero, a
    /// label of that many octets before them. One record is owned by, or points to, the whole name.
    /// </summary>
    private static byte[] LongName(int labels, int last, bool asTarget) => Chained(asTarget, data =>
    {
        int previous = QuestionName;

        for (int label = 0; label < labels; label++)
        {
            int at = data.Position;
            data.Name(new string('a', 63), previous);
            previous = at;
        }

        if (last > 0)
        {
            int at = data.Position;
            data.Name(new string('b', last), previous);
            previous = at;
        }

        return previous;
    });

    /// <summary>
    /// A message whose first record, of the NULL type that Validation skips, carries the pointers
    /// <paramref name="area"/> writes, so that they are part of the message without being read as a
    /// record; and whose second record is owned by, or is a CNAME to, the name the area returns.
    /// </summary>
    private static byte[] Chained(bool asTarget, Func<Writer, int> area)
    {
        Writer writer = Header(2);
        int name = QuestionName;
        writer.Record(QuestionName, 10, data => name = area(data));

        return Single(writer, name, asTarget);
    }

    /// <summary>The one record of a pointer shape: a TXT record owned by the name at <paramref name="name"/>, or a CNAME pointing to it.</summary>
    private static byte[] Single(Writer writer, int name, bool asTarget)
    {
        if (asTarget)
        {
            writer.Record(QuestionName, 5, data => data.Pointer(name));
        }
        else
        {
            writer.Record(name, 16, data => data.CharacterStrings("chained"));
        }

        return writer.Build("pointers").Message;
    }

    /// <summary>The header of an authoritative answer with no error and one question, and that question, for <see cref="QueryName"/> TXT, unless the caller writes its own.</summary>
    private static Writer Header(int answers, bool question = true)
    {
        Writer writer = new();
        writer.Raw(Id >> 8, Id & 0xFF, 0x84, 0x00);
        writer.Count("QDCOUNT", 1);
        writer.Count("ANCOUNT", answers);
        writer.Count("NSCOUNT", 0);
        writer.Count("ARCOUNT", 0);

        if (question)
        {
            writer.Name(QueryName, -1);
            writer.Raw(0x00, 0x10, 0x00, 0x01);
        }

        return writer;
    }

    private static byte[] WriteField(byte[] bytes, DnsLengthField field, int value)
    {
        if (field.Offset + field.Width > bytes.Length)
        {
            return bytes;
        }

        byte[] mutated = (byte[])bytes.Clone();

        if (field.Width is 2)
        {
            BinaryPrimitives.WriteUInt16BigEndian(mutated.AsSpan(field.Offset), (ushort)value);
        }
        else
        {
            mutated[field.Offset] = (byte)value;
        }

        return mutated;
    }

    private static byte[] WithIdOf(byte[] sample, byte[] message)
    {
        if (sample.Length >= 2)
        {
            message[0] = sample[0];
            message[1] = sample[1];
        }

        return message;
    }

    /// <summary>Writes a message front to back, keeping where each length field went.</summary>
    private sealed class Writer
    {
        private readonly List<byte> _bytes = [];
        private readonly List<DnsLengthField> _fields = [];

        public int Position => _bytes.Count;

        public void Raw(params int[] octets) => _bytes.AddRange(octets.Select(octet => (byte)octet));

        public void Count(string field, int value)
        {
            _fields.Add(new DnsLengthField(Position, 2, field, value));
            _bytes.AddRange([(byte)(value >> 8), (byte)value]);
        }

        public void Pointer(int offset) => _bytes.AddRange([(byte)(0xC0 | (offset >> 8)), (byte)offset]);

        /// <summary>The labels of <paramref name="name"/>, then a pointer to <paramref name="rest"/>, or the root when it is negative.</summary>
        public void Name(string name, int rest)
        {
            foreach (string label in name.Split('.'))
            {
                _fields.Add(new DnsLengthField(Position, 1, "label length", label.Length));
                _bytes.Add((byte)label.Length);
                _bytes.AddRange(Encoding.ASCII.GetBytes(label));
            }

            if (rest < 0)
            {
                _bytes.Add(0);
            }
            else
            {
                Pointer(rest);
            }
        }

        public void CharacterStrings(params string[] strings)
        {
            foreach (string text in strings)
            {
                _fields.Add(new DnsLengthField(Position, 1, "character-string length", text.Length));
                _bytes.Add((byte)text.Length);
                _bytes.AddRange(Encoding.ASCII.GetBytes(text));
            }
        }

        /// <summary>A record owned by a pointer to <paramref name="owner"/>; returns where its data starts.</summary>
        public int Record(int owner, ushort type, Action<Writer> data)
        {
            Pointer(owner);

            return Rest(type, data);
        }

        /// <summary>A record owned by <paramref name="label"/> and a pointer to <paramref name="rest"/>; returns where its owner name starts.</summary>
        public int RecordNamed(string label, int rest, ushort type, Action<Writer> data)
        {
            int at = Position;
            Name(label, rest);
            Rest(type, data);

            return at;
        }

        public DnsSample Build(string name) => new(name, [.. _bytes], [.. _fields]);

        /// <summary>Type, IN, a TTL of 60, RDLENGTH and the data; returns where the data starts.</summary>
        private int Rest(ushort type, Action<Writer> data)
        {
            _bytes.AddRange([(byte)(type >> 8), (byte)type, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x00]);
            int length = Position - 2;
            int start = Position;
            data(this);
            int written = Position - start;
            _bytes[length] = (byte)(written >> 8);
            _bytes[length + 1] = (byte)written;
            _fields.Add(new DnsLengthField(length, 2, "RDLENGTH", written));

            return start;
        }
    }
}
