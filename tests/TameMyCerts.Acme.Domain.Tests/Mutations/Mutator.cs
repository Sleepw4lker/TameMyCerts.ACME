using System.Buffers.Text;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace TameMyCerts.Acme.Tests;

/// <summary>
/// Seeded, deterministic mutation of known-good samples, written with nothing but the base class
/// library: bit flips, byte insertions and deletions, truncation, DER length-field corruption,
/// base64url re-encodings, JSON member duplication, removal and type swaps, and JSON members added or
/// set to values a typed reader has to refuse. The same seed gives
/// the same mutations on every run and every machine, and each <see cref="Mutation"/> carries its
/// seed and iteration into the failure message, so a failure reproduces exactly.
/// </summary>
/// <remarks>
/// Linked into every suite that mutates a parser's input, like <c>TestHashes</c>. It is test code,
/// so the coverage gate does not measure it; what keeps it honest is that every target test
/// asserts it was handed mutations that reach the parser at all.
/// The seeded generators go as far as <see cref="MutationRun.Current"/> says: as written in the
/// fast suite, further in a long run started by hand.
/// </remarks>
public static class Mutator
{
    /// <summary>The name of the member the adding mode of <see cref="JsonMembers"/> gives every object.</summary>
    public const string AddedMemberName = "unknownMember";

    /// <summary>Bytes that sit at the edges of a signed octet, or that mean something to JSON or DER.</summary>
    private static readonly byte[] s_interestingBytes = [0x00, 0x01, 0x7F, 0x80, 0xFF, 0x20, 0x22, 0x5C, 0x30, 0xA0];

    /// <summary>Text that means something to a semicolon-separated tag=value record, or that looks like it.</summary>
    private static readonly string[] s_interestingText = [";", "=", " ", "\t", "\"", "\0", "a", "-", "*", "é", "；", "＝", "\r\n", ";;"];

    private static readonly JsonWriterOptions s_writerOptions = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>
    /// The values the adding mode of <see cref="JsonMembers"/> sets a member to, as JSON text
    /// written verbatim: what a reader that expects a string, a boolean or a small integer has to
    /// refuse rather than fail on. A string holding an unpaired surrogate escape is valid JSON that
    /// cannot become a .NET string (#1092).
    /// </summary>
    public static IReadOnlyList<(string Name, string Json)> HostileValues { get; } =
    [
        ("null", "null"),
        ("a nested object", """{"nested":{"deeper":[{"deepest":null}]}}"""),
        ("an array", """[1,"two",null,{},[]]"""),
        ("an unpaired high surrogate escape", "\"\\ud800\""),
        ("an unpaired low surrogate escape between letters", "\"a\\udc00b\""),
        ("a 10,000-character string", "\"" + new string('a', 10_000) + "\""),
        ("int.MaxValue + 1", "2147483648"),
        ("int.MinValue - 1", "-2147483649"),
        ("long.MaxValue + 1", "9223372036854775808"),
        ("long.MinValue - 1", "-9223372036854775809"),
        ("double.MaxValue", "1.7976931348623157e308"),
        ("beyond double.MaxValue", "1e309"),
        ("the smallest subnormal double", "5e-324"),
        ("a small integer in exponent form", "4E0"),
    ];

    /// <summary>Random byte-level changes: a flipped bit, an inserted, deleted or overwritten byte, a repeated run.</summary>
    /// <param name="sample">The known-good input.</param>
    /// <param name="seed">The seed, in round 0.</param>
    /// <param name="count">How many mutations the fast suite makes.</param>
    /// <param name="run">How far to go; <see cref="MutationRun.Current"/> when null.</param>
    public static IEnumerable<Mutation> Bytes(byte[] sample, int seed, int count, MutationRun? run = null) =>
        (run ?? MutationRun.Current).Expand(seed, count, (roundSeed, roundCount) => BytesOf(sample, roundSeed, roundCount));

    private static IEnumerable<Mutation> BytesOf(byte[] sample, int seed, int count)
    {
        Random random = new(seed);
        int length = Math.Max(sample.Length, 1);

        for (int iteration = 0; iteration < count; iteration++)
        {
            int position = random.Next(length);

            yield return random.Next(5) switch
            {
                0 => FlipBit(seed, iteration, position, random.Next(8)),
                1 => Insert(seed, iteration, position, random.Next(2) is 0 ? s_interestingBytes[random.Next(s_interestingBytes.Length)] : (byte)random.Next(256)),
                2 => Delete(seed, iteration, position, 1 + random.Next(4)),
                3 => Overwrite(seed, iteration, position, s_interestingBytes[random.Next(s_interestingBytes.Length)]),
                _ => Repeat(seed, iteration, position, 1 + random.Next(8)),
            };
        }
    }

    /// <summary>The sample cut short at every length below <paramref name="bound"/> and at every length within <paramref name="bound"/> of its end. Not random; the seed is 0.</summary>
    public static IEnumerable<Mutation> Truncations(byte[] sample, int bound)
    {
        int[] lengths =
        [
            .. Enumerable.Range(0, Math.Min(bound, sample.Length))
                .Concat(Enumerable.Range(Math.Max(0, sample.Length - bound), Math.Min(bound, sample.Length)))
                .Distinct()
                .Order(),
        ];

        for (int iteration = 0; iteration < lengths.Length; iteration++)
        {
            int length = lengths[iteration];

            yield return new Mutation(0, iteration, $"truncated to {length} of {sample.Length} bytes", bytes => bytes[..Math.Min(length, bytes.Length)]);
        }
    }

    /// <summary>
    /// Corrupted DER length fields: one header of the sample's TLV tree (constructed values, and an
    /// OCTET STRING or BIT STRING whose contents are DER themselves) gets a length that is one off,
    /// zero, indefinite, reserved, not minimal, absurdly large or too long to read.
    /// </summary>
    /// <param name="sample">The known-good input.</param>
    /// <param name="seed">The seed, in round 0.</param>
    /// <param name="count">How many mutations the fast suite makes.</param>
    /// <param name="run">How far to go; <see cref="MutationRun.Current"/> when null.</param>
    public static IEnumerable<Mutation> DerLengths(byte[] sample, int seed, int count, MutationRun? run = null) =>
        (run ?? MutationRun.Current).Expand(seed, count, (roundSeed, roundCount) => DerLengthsOf(sample, roundSeed, roundCount));

    private static IEnumerable<Mutation> DerLengthsOf(byte[] sample, int seed, int count)
    {
        List<DerHeader> headers = [];
        Walk(sample, 0, sample.Length, headers);

        if (headers.Count is 0)
        {
            yield break;
        }

        Random random = new(seed);

        for (int iteration = 0; iteration < count; iteration++)
        {
            DerHeader header = headers[random.Next(headers.Count)];
            (string name, byte[] length) = CorruptLength(header.ContentLength, random.Next(12));

            yield return new Mutation(
                seed,
                iteration,
                $"length of the TLV at offset {header.TagOffset} ({header.ContentLength}) set to {name}: {Convert.ToHexString(length)}",
                bytes => Splice(bytes, header.LengthOffset, header.LengthOctets, length));
        }
    }

    /// <summary>
    /// A base64url value re-encoded the ways RFC 7515 §2 rules out: padded, in the standard
    /// alphabet, with white space or line breaks. Applied to the ASCII of the value. Not random;
    /// the seed is 0.
    /// </summary>
    public static IEnumerable<Mutation> Base64UrlReencodings(string encoded)
    {
        (string Kind, Func<string, string> Change)[] variants =
        [
            ("padded with '='", value => value.Length % 4 is 0 ? value + "==" : value.PadRight(value.Length + 4 - (value.Length % 4), '=')),
            ("one '=' appended", value => value + "="),
            ("in the standard base64 alphabet", value => value.Replace('-', '+').Replace('_', '/')),
            ("standard base64 with padding", value => Convert.ToBase64String(Base64Url.DecodeFromChars(value))),
            ("with a space in the middle", value => value.Insert(value.Length / 2, " ")),
            ("with a trailing line feed", value => value + "\n"),
            ("with a leading tab", value => "\t" + value),
            ("with CRLF line breaks every 16 characters", value => string.Join("\r\n", value.Chunk(16).Select(chunk => new string(chunk)))),
        ];

        int iteration = 0;

        foreach ((string kind, Func<string, string> change) in variants)
        {
            if (change(encoded) == encoded)
            {
                continue;
            }

            yield return new Mutation(0, iteration++, "base64url " + kind, bytes => Encoding.ASCII.GetBytes(change(Encoding.ASCII.GetString(bytes))));
        }
    }

    /// <summary>
    /// Every JSON member of the sample, at every depth, removed, duplicated, swapped for a value of
    /// another type, or duplicated with such a value before or after it, so that a reader that
    /// takes the first and one that takes the lexically last disagree. With
    /// <paramref name="adding"/>, instead: every object, at every depth, given a member nobody
    /// knows, <see cref="AddedMemberName"/>, and every existing member set, each time with one of
    /// the <see cref="HostileValues"/>. A change that leaves the document as it was, a member set to
    /// the value it already holds, is not yielded. Not random; the seed is 0.
    /// </summary>
    public static IEnumerable<Mutation> JsonMembers(string json, bool adding = false) =>
        adding ? JsonAdditions(json) : JsonChanges(json);

    private static IEnumerable<Mutation> JsonAdditions(string json)
    {
        int objects = ObjectsOf(JsonNode.Parse(json)).Count;
        int members = MembersOf(JsonNode.Parse(json)).Count;
        string unedited = Unedited(json);
        int iteration = 0;

        for (int target = 0; target < objects; target++)
        {
            foreach ((string name, string value) in HostileValues)
            {
                int index = target;

                yield return new Mutation(
                    0,
                    iteration++,
                    $"JSON object {index}: member '{AddedMemberName}' added as {name}",
                    bytes => Encoding.UTF8.GetBytes(AddMember(Encoding.UTF8.GetString(bytes), index, value)));
            }
        }

        for (int target = 0; target < members; target++)
        {
            foreach ((string name, string value) in HostileValues)
            {
                int index = target;

                if (SetMember(json, index, value) == unedited)
                {
                    // The member already holds this value: setting it changes nothing.
                    continue;
                }

                yield return new Mutation(
                    0,
                    iteration++,
                    $"JSON member {index} ({NameOf(json, index)}) set to {name}",
                    bytes => Encoding.UTF8.GetBytes(SetMember(Encoding.UTF8.GetString(bytes), index, value)));
            }
        }
    }

    private static IEnumerable<Mutation> JsonChanges(string json)
    {
        int members = MembersOf(JsonNode.Parse(json)).Count;
        JsonEdit[] edits = Enum.GetValues<JsonEdit>();
        string unedited = Unedited(json);

        for (int member = 0; member < members; member++)
        {
            foreach (JsonEdit edit in edits)
            {
                int target = member;

                if (EditMember(json, target, edit) == unedited)
                {
                    // The edit writes the value the member already has, true for a member that is
                    // true say: it changes nothing. Its iteration stays unused, so that the others
                    // keep theirs.
                    continue;
                }

                yield return new Mutation(
                    0,
                    (member * edits.Length) + (int)edit,
                    $"JSON member {target} ({NameOf(json, target)}): {edit}",
                    bytes => Encoding.UTF8.GetBytes(EditMember(Encoding.UTF8.GetString(bytes), target, edit)));
            }
        }
    }

    /// <summary>
    /// Random changes to text made of semicolon-separated parts: characters deleted, inserted,
    /// replaced or changed in case, parts repeated, swapped or removed, the text cut short.
    /// </summary>
    /// <param name="sample">The known-good input.</param>
    /// <param name="seed">The seed, in round 0.</param>
    /// <param name="count">How many mutations the fast suite makes.</param>
    /// <param name="run">How far to go; <see cref="MutationRun.Current"/> when null.</param>
    public static IEnumerable<Mutation> Text(string sample, int seed, int count, MutationRun? run = null) =>
        (run ?? MutationRun.Current).Expand(seed, count, (roundSeed, roundCount) => TextOf(sample, roundSeed, roundCount));

    private static IEnumerable<Mutation> TextOf(string sample, int seed, int count)
    {
        Random random = new(seed);
        int length = Math.Max(sample.Length, 1);
        int parts = sample.Split(';').Length;

        for (int iteration = 0; iteration < count; iteration++)
        {
            int position = random.Next(length);
            string interesting = s_interestingText[random.Next(s_interestingText.Length)];
            int part = random.Next(parts);
            int other = random.Next(parts);

            (string kind, Func<string, string> change) = random.Next(8) switch
            {
                0 => TextEdit($"{1 + (position % 3)} characters deleted at {position}", text => text.Remove(Math.Min(position, text.Length), Math.Min(1 + (position % 3), text.Length - Math.Min(position, text.Length)))),
                1 => TextEdit($"'{Escape(interesting)}' inserted at {position}", text => text.Insert(Math.Min(position, text.Length), interesting)),
                2 => TextEdit($"character {position} replaced by '{Escape(interesting)}'", text => text.Length is 0 ? interesting : text.Remove(position % text.Length, 1).Insert(position % text.Length, interesting)),
                3 => TextEdit($"part {part} repeated", text => WithParts(text, list => list.Insert(part % list.Count, list[part % list.Count]))),
                4 => TextEdit($"parts {part} and {other} swapped", text => WithParts(text, list => (list[part % list.Count], list[other % list.Count]) = (list[other % list.Count], list[part % list.Count]))),
                5 => TextEdit($"case of character {position} flipped", text => text.Length is 0 ? text : FlipCase(text, position % text.Length)),
                6 => TextEdit($"cut short at {position}", text => text[..Math.Min(position, text.Length)]),
                _ => TextEdit($"part {part} removed", text => WithParts(text, list => list.RemoveAt(part % list.Count))),
            };

            yield return new Mutation(seed, iteration, kind, bytes => Encoding.UTF8.GetBytes(change(Encoding.UTF8.GetString(bytes))));
        }
    }

    private static (string Kind, Func<string, string> Change) TextEdit(string kind, Func<string, string> change) => (kind, change);

    private static Mutation FlipBit(int seed, int iteration, int position, int bit) =>
        new(seed, iteration, $"bit {bit} of byte {position} flipped", bytes =>
        {
            if (bytes.Length is 0)
            {
                return bytes;
            }

            byte[] mutated = (byte[])bytes.Clone();
            mutated[position % mutated.Length] ^= (byte)(1 << bit);

            return mutated;
        });

    private static Mutation Insert(int seed, int iteration, int position, byte value) =>
        new(seed, iteration, $"0x{value:X2} inserted at {position}", bytes => Splice(bytes, Math.Min(position, bytes.Length), 0, [value]));

    private static Mutation Delete(int seed, int iteration, int position, int run) =>
        new(seed, iteration, $"{run} bytes deleted at {position}", bytes =>
        {
            int start = Math.Min(position, bytes.Length);

            return Splice(bytes, start, Math.Min(run, bytes.Length - start), []);
        });

    private static Mutation Overwrite(int seed, int iteration, int position, byte value) =>
        new(seed, iteration, $"byte {position} overwritten with 0x{value:X2}", bytes =>
            bytes.Length is 0 ? bytes : Splice(bytes, position % bytes.Length, 1, [value]));

    private static Mutation Repeat(int seed, int iteration, int position, int run) =>
        new(seed, iteration, $"{run} bytes at {position} repeated", bytes =>
        {
            int start = Math.Min(position, bytes.Length);
            byte[] copy = bytes[start..Math.Min(start + run, bytes.Length)];

            return Splice(bytes, start, 0, copy);
        });

    private static byte[] Splice(byte[] bytes, int offset, int removed, byte[] inserted)
    {
        if (offset > bytes.Length)
        {
            return bytes;
        }

        removed = Math.Min(removed, bytes.Length - offset);

        return [.. bytes.AsSpan(0, offset), .. inserted, .. bytes.AsSpan(offset + removed)];
    }

    private static (string Name, byte[] Length) CorruptLength(int length, int choice) => choice switch
    {
        0 => ("one more", MinimalLength(length + 1)),
        1 => ("one less", MinimalLength(Math.Max(length - 1, 0))),
        2 => ("zero", [0x00]),
        3 => ("127", [0x7F]),
        4 => ("indefinite", [0x80]),
        5 => ("the reserved form", [0xFF]),
        6 => ("a non-minimal one-octet long form", [0x81, (byte)Math.Min(length, 255)]),
        7 => ("a non-minimal two-octet long form", [0x82, (byte)(length >> 8), (byte)length]),
        8 => ("2^31 - 1", [0x84, 0x7F, 0xFF, 0xFF, 0xFF]),
        9 => ("2^32 - 1", [0x84, 0xFF, 0xFF, 0xFF, 0xFF]),
        10 => ("nine length octets", [0x89, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        _ => ("twice the content", MinimalLength(length * 2)),
    };

    private static byte[] MinimalLength(int length) => length switch
    {
        < 0x80 => [(byte)length],
        < 0x100 => [0x81, (byte)length],
        < 0x10000 => [0x82, (byte)(length >> 8), (byte)length],
        _ => [0x83, (byte)(length >> 16), (byte)(length >> 8), (byte)length],
    };

    /// <summary>Reads the TLVs between <paramref name="start"/> and <paramref name="end"/>; true only when they fill it exactly.</summary>
    private static bool Walk(byte[] data, int start, int end, List<DerHeader> headers)
    {
        int position = start;

        while (position < end)
        {
            int tagOffset = position;
            byte tag = data[position++];

            if ((tag & 0x1F) is 0x1F)
            {
                while (position < end && (data[position] & 0x80) is not 0)
                {
                    position++;
                }

                position++;
            }

            if (position >= end)
            {
                return false;
            }

            int lengthOffset = position;
            int first = data[position++];
            int contentLength;

            if (first < 0x80)
            {
                contentLength = first;
            }
            else
            {
                int octets = first & 0x7F;

                if (octets is 0 or > 3 || position + octets > end)
                {
                    return false;
                }

                contentLength = 0;

                for (int index = 0; index < octets; index++)
                {
                    contentLength = (contentLength << 8) | data[position++];
                }
            }

            if (position + contentLength > end)
            {
                return false;
            }

            headers.Add(new DerHeader(tagOffset, lengthOffset, position - lengthOffset, contentLength));

            bool constructed = (tag & 0x20) is not 0;

            // An OCTET STRING or BIT STRING (after its unused-bits octet) often wraps DER of its
            // own: an extension's value, a signature. Its headers count when it reads as DER.
            int inner = tag switch
            {
                0x04 => position,
                0x03 => position + 1,
                _ => -1,
            };

            if (constructed)
            {
                Walk(data, position, position + contentLength, headers);
            }
            else if (inner >= 0 && inner < position + contentLength)
            {
                List<DerHeader> wrapped = [];

                if (Walk(data, inner, position + contentLength, wrapped))
                {
                    headers.AddRange(wrapped);
                }
            }

            position += contentLength;
        }

        return true;
    }

    private static List<(JsonObject Parent, string Name)> MembersOf(JsonNode? node)
    {
        List<(JsonObject, string)> members = [];
        Collect(node, members);

        return members;
    }

    private static void Collect(JsonNode? node, List<(JsonObject, string)> members)
    {
        if (node is JsonObject json)
        {
            foreach (KeyValuePair<string, JsonNode?> member in json)
            {
                members.Add((json, member.Key));
                Collect(member.Value, members);
            }
        }
        else if (node is JsonArray array)
        {
            foreach (JsonNode? item in array)
            {
                Collect(item, members);
            }
        }
    }

    /// <summary>Every JSON object of the document, the root first, in the order they are written.</summary>
    private static List<JsonObject> ObjectsOf(JsonNode? node)
    {
        List<JsonObject> objects = [];

        void Visit(JsonNode? current)
        {
            if (current is JsonObject json)
            {
                objects.Add(json);

                foreach (KeyValuePair<string, JsonNode?> member in json)
                {
                    Visit(member.Value);
                }
            }
            else if (current is JsonArray array)
            {
                foreach (JsonNode? item in array)
                {
                    Visit(item);
                }
            }
        }

        Visit(node);

        return objects;
    }

    private static string NameOf(string json, int target) => MembersOf(JsonNode.Parse(json))[target].Name;

    private static string AddMember(string json, int target, string value)
    {
        var root = JsonNode.Parse(json);
        List<JsonObject> objects = ObjectsOf(root);

        return target < objects.Count ? Rewritten(root, objects[target], null, value) : json;
    }

    private static string SetMember(string json, int target, string value)
    {
        var root = JsonNode.Parse(json);
        List<(JsonObject Parent, string Name)> members = MembersOf(root);

        return target < members.Count ? Rewritten(root, null, members[target], value) : json;
    }

    /// <summary>
    /// The document written again with <paramref name="value"/>, JSON text written verbatim, added
    /// to the object <paramref name="addTo"/> as <see cref="AddedMemberName"/> or put in place of
    /// the member <paramref name="set"/>.
    /// </summary>
    private static string Rewritten(JsonNode? root, JsonObject? addTo, (JsonObject Parent, string Name)? set, string value)
    {
        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, s_writerOptions))
        {
            WriteRewritten(writer, root, addTo, set, value);
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static void WriteRewritten(Utf8JsonWriter writer, JsonNode? node, JsonObject? addTo, (JsonObject Parent, string Name)? set, string value)
    {
        switch (node)
        {
            case JsonObject json:
                writer.WriteStartObject();

                foreach (KeyValuePair<string, JsonNode?> member in json)
                {
                    writer.WritePropertyName(member.Key);

                    if (set is { } target && ReferenceEquals(json, target.Parent) && member.Key == target.Name)
                    {
                        writer.WriteRawValue(value, skipInputValidation: true);
                    }
                    else
                    {
                        WriteRewritten(writer, member.Value, addTo, set, value);
                    }
                }

                if (ReferenceEquals(json, addTo))
                {
                    writer.WritePropertyName(AddedMemberName);
                    writer.WriteRawValue(value, skipInputValidation: true);
                }

                writer.WriteEndObject();
                break;
            case JsonArray array:
                writer.WriteStartArray();

                foreach (JsonNode? item in array)
                {
                    WriteRewritten(writer, item, addTo, set, value);
                }

                writer.WriteEndArray();
                break;
            case null:
                writer.WriteNullValue();
                break;
            default:
                node.WriteTo(writer);
                break;
        }
    }

    private static string EditMember(string json, int target, JsonEdit edit)
    {
        var root = JsonNode.Parse(json);
        List<(JsonObject Parent, string Name)> members = MembersOf(root);

        if (target >= members.Count)
        {
            return json;
        }

        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, s_writerOptions))
        {
            Write(writer, root, members[target], edit);
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    /// <summary>The document written the way the edits write it, with nothing changed: what an edit that changes nothing yields.</summary>
    private static string Unedited(string json)
    {
        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, s_writerOptions))
        {
            // A member of an object outside the document: nothing in it is the target.
            Write(writer, JsonNode.Parse(json), (new JsonObject(), string.Empty), JsonEdit.Removed);
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static void Write(Utf8JsonWriter writer, JsonNode? node, (JsonObject Parent, string Name) target, JsonEdit edit)
    {
        switch (node)
        {
            case JsonObject json:
                writer.WriteStartObject();

                foreach (KeyValuePair<string, JsonNode?> member in json)
                {
                    if (ReferenceEquals(json, target.Parent) && member.Key == target.Name)
                    {
                        WriteEdited(writer, member.Key, member.Value, target, edit);
                    }
                    else
                    {
                        writer.WritePropertyName(member.Key);
                        Write(writer, member.Value, target, edit);
                    }
                }

                writer.WriteEndObject();
                break;
            case JsonArray array:
                writer.WriteStartArray();

                foreach (JsonNode? item in array)
                {
                    Write(writer, item, target, edit);
                }

                writer.WriteEndArray();
                break;
            case null:
                writer.WriteNullValue();
                break;
            default:
                node.WriteTo(writer);
                break;
        }
    }

    private static void WriteEdited(Utf8JsonWriter writer, string name, JsonNode? value, (JsonObject Parent, string Name) target, JsonEdit edit)
    {
        void Original()
        {
            writer.WritePropertyName(name);
            Write(writer, value, target, edit);
        }

        void Other(Action<Utf8JsonWriter> write)
        {
            writer.WritePropertyName(name);
            write(writer);
        }

        switch (edit)
        {
            case JsonEdit.Removed:
                break;
            case JsonEdit.Duplicated:
                Original();
                Original();
                break;
            case JsonEdit.FollowedByAnEmptyString:
                Original();
                Other(w => w.WriteStringValue(string.Empty));
                break;
            case JsonEdit.FollowedByNull:
                Original();
                Other(w => w.WriteNullValue());
                break;
            case JsonEdit.PrecededByAnEmptyString:
                Other(w => w.WriteStringValue(string.Empty));
                Original();
                break;
            case JsonEdit.Null:
                Other(w => w.WriteNullValue());
                break;
            case JsonEdit.True:
                Other(w => w.WriteBooleanValue(true));
                break;
            case JsonEdit.Zero:
                Other(w => w.WriteNumberValue(0));
                break;
            case JsonEdit.EmptyString:
                Other(w => w.WriteStringValue(string.Empty));
                break;
            case JsonEdit.EmptyArray:
                Other(w =>
                {
                    w.WriteStartArray();
                    w.WriteEndArray();
                });
                break;
            case JsonEdit.EmptyObject:
                Other(w =>
                {
                    w.WriteStartObject();
                    w.WriteEndObject();
                });
                break;
            case JsonEdit.AsJsonText:
                Other(w => w.WriteStringValue(value?.ToJsonString() ?? "null"));
                break;
            default:
                Other(w =>
                {
                    w.WriteStartArray();
                    Write(w, value, target, edit);
                    w.WriteEndArray();
                });
                break;
        }
    }

    private static string WithParts(string text, Action<List<string>> change)
    {
        List<string> parts = [.. text.Split(';')];
        change(parts);

        return string.Join(';', parts);
    }

    private static string FlipCase(string text, int position)
    {
        char character = text[position];
        char flipped = char.IsUpper(character) ? char.ToLowerInvariant(character) : char.ToUpperInvariant(character);

        return string.Concat(text.AsSpan(0, position), flipped.ToString(), text.AsSpan(position + 1));
    }

    private static string Escape(string text) =>
        string.Concat(text.Select(character => character is < ' ' or > '~' ? $"\\u{(int)character:x4}" : character.ToString()));

    private enum JsonEdit
    {
        Removed,
        Duplicated,
        FollowedByAnEmptyString,
        FollowedByNull,
        PrecededByAnEmptyString,
        Null,
        True,
        Zero,
        EmptyString,
        EmptyArray,
        EmptyObject,
        AsJsonText,
        WrappedInAnArray,
    }

    /// <summary>Where one TLV's tag and length sit, and how long its contents are.</summary>
    private sealed record DerHeader(int TagOffset, int LengthOffset, int LengthOctets, int ContentLength);
}
