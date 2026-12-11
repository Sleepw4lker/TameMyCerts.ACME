using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Domain.Tests.Mutations;

/// <summary>
/// Self-tests of the mutation generators, which the target suites otherwise trust only through
/// their minimum counts: a seed gives the same mutations every time; <see cref="Mutator.DerLengths"/>
/// reaches every TLV header of a known structure, <see cref="Mutator.Truncations"/> every length it
/// promises, <see cref="Mutator.Base64UrlReencodings"/> each of its variants and
/// <see cref="CertificateExtensionEdits.Structural"/> each of its edits; and
/// <see cref="Mutator.JsonMembers"/> never hands back the document it was given. Its adding mode
/// (#1116): every object, at every depth, gains an unknown member, and every member is set, each
/// time with one of the hostile values, written verbatim, with the rest of the document left as it
/// was.
/// </summary>
public sealed class MutatorTests
{
    /// <summary>
    /// A DER structure with every kind of header <see cref="Mutator.DerLengths"/> looks for, each
    /// commented with its offset: constructed values, an OCTET STRING and a BIT STRING that wrap
    /// DER, an OCTET STRING whose contents only look like DER, and a long-form length.
    /// </summary>
    private static readonly byte[] s_der =
    [
        0x30, 0x81, 0x9B,         // 0: SEQUENCE of 155 octets
        0x02, 0x01, 0x05,         // 3: INTEGER 5
        0x04, 0x04,               // 6: OCTET STRING wrapping
        0x30, 0x02,               // 8: SEQUENCE
        0x05, 0x00,               // 10: NULL
        0x03, 0x04, 0x00,         // 12: BIT STRING, no unused bits, wrapping
        0x01, 0x01, 0xFF,         // 15: BOOLEAN TRUE
        0x04, 0x02, 0x01, 0x05,   // 18: OCTET STRING whose BOOLEAN would run past its end
        0xA0, 0x03,               // 22: [0], constructed
        0x0C, 0x01, 0x61,         // 24: UTF8String "a"
        0x0C, 0x81, 0x80,         // 27: UTF8String of 128 octets, in the long form
        .. Enumerable.Repeat((byte)'a', 128),
    ];

    /// <summary>Every header of <see cref="s_der"/>: its tag's offset and its content length.</summary>
    private static readonly (int Offset, int Length)[] s_derHeaders =
        [(0, 155), (3, 1), (6, 4), (8, 2), (10, 0), (12, 4), (15, 1), (18, 2), (22, 3), (24, 1), (27, 128)];

    private const string Sample = """{"a":1,"b":{"c":"x"},"d":[{"e":true}]}""";

    /// <summary>The sample's objects, root first in document order: the root, <c>b</c>, the item of <c>d</c>.</summary>
    private const int Objects = 3;

    /// <summary>The sample's members at every depth: a, b, c, d, e.</summary>
    private const int Members = 5;

    [Fact]
    public void Adds_an_unknown_member_to_every_object_and_sets_every_member_once_per_hostile_value()
    {
        Mutation[] mutations = [.. Mutator.JsonMembers(Sample, adding: true)];
        string[] mutated = [.. mutations.Select(mutation => Encoding.UTF8.GetString(mutation.Apply(Encoding.UTF8.GetBytes(Sample))))];

        Assert.Equal((Objects + Members) * Mutator.HostileValues.Count, mutations.Length);
        Assert.Equal(Enumerable.Range(0, mutations.Length), mutations.Select(mutation => mutation.Iteration));
        Assert.All(mutations, mutation => Assert.Equal(0, mutation.Seed));
        Assert.Equal(mutated.Length, mutated.Distinct(StringComparer.Ordinal).Count());
        Assert.DoesNotContain(Sample, mutated);
    }

    [Fact]
    public void Writes_each_hostile_value_verbatim_where_it_adds_or_sets_a_member()
    {
        (string name, string value) = Mutator.HostileValues.Single(hostile => hostile.Name == "an unpaired high surrogate escape");
        var byKind = Mutator.JsonMembers(Sample, adding: true)
            .ToDictionary(mutation => mutation.Kind, mutation => Encoding.UTF8.GetString(mutation.Apply(Encoding.UTF8.GetBytes(Sample))));

        Assert.Equal(
            $$"""{"a":1,"b":{"c":"x"},"d":[{"e":true}],"unknownMember":{{value}}}""",
            byKind[$"JSON object 0: member 'unknownMember' added as {name}"]);
        Assert.Equal(
            $$"""{"a":1,"b":{"c":"x","unknownMember":{{value}}},"d":[{"e":true}]}""",
            byKind[$"JSON object 1: member 'unknownMember' added as {name}"]);
        Assert.Equal(
            $$"""{"a":1,"b":{"c":"x"},"d":[{"e":true,"unknownMember":{{value}}}]}""",
            byKind[$"JSON object 2: member 'unknownMember' added as {name}"]);
        Assert.Equal(
            $$"""{"a":1,"b":{"c":{{value}}},"d":[{"e":true}]}""",
            byKind[$"JSON member 2 (c) set to {name}"]);
        Assert.Equal(
            $$"""{"a":1,"b":{"c":"x"},"d":[{"e":{{value}}}]}""",
            byKind[$"JSON member 4 (e) set to {name}"]);
    }

    [Fact]
    public void Every_hostile_value_is_well_formed_JSON_of_the_kind_its_name_says()
    {
        Assert.Equal(
            [
                ("null", JsonValueKind.Null),
                ("a nested object", JsonValueKind.Object),
                ("an array", JsonValueKind.Array),
                ("an unpaired high surrogate escape", JsonValueKind.String),
                ("an unpaired low surrogate escape between letters", JsonValueKind.String),
                ("a 10,000-character string", JsonValueKind.String),
                ("int.MaxValue + 1", JsonValueKind.Number),
                ("int.MinValue - 1", JsonValueKind.Number),
                ("long.MaxValue + 1", JsonValueKind.Number),
                ("long.MinValue - 1", JsonValueKind.Number),
                ("double.MaxValue", JsonValueKind.Number),
                ("beyond double.MaxValue", JsonValueKind.Number),
                ("the smallest subnormal double", JsonValueKind.Number),
                ("a small integer in exponent form", JsonValueKind.Number),
            ],
            Mutator.HostileValues.Select(hostile =>
            {
                using var document = JsonDocument.Parse(hostile.Json);

                return (hostile.Name, document.RootElement.ValueKind);
            }));

        Assert.Contains(Mutator.HostileValues, hostile => hostile.Json.Length == 10_002);
        Assert.Contains(Mutator.HostileValues, hostile => hostile.Json.Contains("\\ud800", StringComparison.Ordinal));
        Assert.Contains(Mutator.HostileValues, hostile => hostile.Json.Contains('E', StringComparison.Ordinal));
    }

    [Fact]
    public void Leaves_the_changing_mode_as_it_was()
    {
        // The changing mode is what every existing target test was calibrated against: thirteen
        // edits of every member, but true for 'e', which is true already.
        Assert.Equal((Members * 13) - 1, Mutator.JsonMembers(Sample).Count());
        Assert.DoesNotContain(Mutator.JsonMembers(Sample), mutation => mutation.Kind.Contains(Mutator.AddedMemberName, StringComparison.Ordinal));
    }

    [Fact]
    public void Leaves_a_document_without_the_objects_and_members_of_the_sample_as_it_is()
    {
        // A mutation is applied to the sample it was made for; one handed a smaller document has
        // nothing to aim at and changes nothing.
        Mutation[] mutations = [.. Mutator.JsonMembers(Sample, adding: true)];
        byte[] smaller = "[]"u8.ToArray();

        Assert.All(mutations, mutation => Assert.Equal("[]", Encoding.UTF8.GetString(mutation.Apply(smaller))));
    }

    [Fact]
    public void The_same_seed_gives_the_same_mutations_and_another_seed_others()
    {
        const string record = "v=1;a=b;c=d";
        byte[] text = Encoding.UTF8.GetBytes(record);

        Assert.Equal(Run(Mutator.Bytes(s_der, 7, 200, MutationRun.Fast), s_der), Run(Mutator.Bytes(s_der, 7, 200, MutationRun.Fast), s_der));
        Assert.Equal(Run(Mutator.DerLengths(s_der, 7, 200, MutationRun.Fast), s_der), Run(Mutator.DerLengths(s_der, 7, 200, MutationRun.Fast), s_der));
        Assert.Equal(Run(Mutator.Text(record, 7, 200, MutationRun.Fast), text), Run(Mutator.Text(record, 7, 200, MutationRun.Fast), text));

        Assert.NotEqual(Run(Mutator.Bytes(s_der, 7, 200, MutationRun.Fast), s_der), Run(Mutator.Bytes(s_der, 8, 200, MutationRun.Fast), s_der));
        Assert.NotEqual(Run(Mutator.DerLengths(s_der, 7, 200, MutationRun.Fast), s_der), Run(Mutator.DerLengths(s_der, 8, 200, MutationRun.Fast), s_der));
        Assert.NotEqual(Run(Mutator.Text(record, 7, 200, MutationRun.Fast), text), Run(Mutator.Text(record, 8, 200, MutationRun.Fast), text));

        // Each mutation carries its seed and its position, which is what a failure message names.
        Mutation[] mutations = [.. Mutator.Bytes(s_der, 7, 200, MutationRun.Fast)];
        Assert.All(mutations, mutation => Assert.Equal(7, mutation.Seed));
        Assert.Equal(Enumerable.Range(0, 200), mutations.Select(mutation => mutation.Iteration));
    }

    [Fact]
    public void DerLengths_reaches_every_TLV_header_of_a_known_structure_and_no_other()
    {
        IEnumerable<(int Offset, int Length)> reached = Mutator.DerLengths(s_der, 3, 2_000, MutationRun.Fast)
            .Select(mutation => Regex.Match(mutation.Kind, @"^length of the TLV at offset (\d+) \((\d+)\)"))
            .Select(match => (int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture), int.Parse(match.Groups[2].Value, CultureInfo.InvariantCulture)))
            .Distinct()
            .Order();

        Assert.Equal(s_derHeaders, reached);
    }

    [Fact]
    public void DerLengths_replaces_the_length_octets_of_the_header_it_names_and_nothing_else()
    {
        foreach (Mutation mutation in Mutator.DerLengths(s_der, 3, 300, MutationRun.Fast))
        {
            Match match = Regex.Match(mutation.Kind, @"^length of the TLV at offset (\d+) .*: ([0-9A-F]+)$");
            int lengthOffset = int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture) + 1;
            byte[] length = Convert.FromHexString(match.Groups[2].Value);
            int octets = s_der[lengthOffset] < 0x80 ? 1 : 1 + (s_der[lengthOffset] & 0x7F);

            Assert.Equal(
                Convert.ToHexString([.. s_der[..lengthOffset], .. length, .. s_der[(lengthOffset + octets)..]]),
                Convert.ToHexString(mutation.Apply(s_der)));
        }
    }

    [Fact]
    public void DerLengths_of_bytes_that_are_not_DER_is_empty()
    {
        Assert.Empty(Mutator.DerLengths([0x30, 0x05, 0x02], 3, 100, MutationRun.Fast));
        Assert.Empty(Mutator.DerLengths([], 3, 100, MutationRun.Fast));
    }

    [Theory]
    [InlineData(100, 10)]
    [InlineData(15, 10)]
    [InlineData(5, 10)]
    public void Truncations_cut_the_sample_at_every_length_within_the_bound_of_either_end_and_never_leave_it_whole(int sampleLength, int bound)
    {
        byte[] sample = [.. Enumerable.Range(0, sampleLength).Select(index => (byte)index)];
        int[] expected = [.. Enumerable.Range(0, sampleLength).Where(length => length < bound || length >= sampleLength - bound)];

        Mutation[] mutations = [.. Mutator.Truncations(sample, bound)];

        Assert.Equal(expected, mutations.Select(mutation => mutation.Apply(sample).Length));
        Assert.All(mutations, mutation => Assert.Equal(sample[..mutation.Apply(sample).Length], mutation.Apply(sample)));
        Assert.All(mutations, mutation => Assert.Equal(0, mutation.Seed));
        Assert.Equal(Enumerable.Range(0, expected.Length), mutations.Select(mutation => mutation.Iteration));
        Assert.Equal($"truncated to 0 of {sampleLength} bytes", mutations[0].Kind);
    }

    [Fact]
    public void Base64UrlReencodings_yields_the_eight_variants_RFC_7515_rules_out()
    {
        // Sixteen octets: 22 characters, two short of a multiple of four, holding both characters
        // that base64url has and standard base64 does not.
        string encoded = Base64Url.EncodeToString([0xFB, 0xFF, 0xBF, 0xFB, 0xFF, 0xBF, 0xFB, 0xFF, 0xBF, 0xFB, 0xFF, 0xBF, 0xFB, 0xFF, 0xBF, 0x00]);

        Mutation[] mutations = [.. Mutator.Base64UrlReencodings(encoded)];

        Assert.Equal("-_-_-_-_-_-_-_-_-_-_AA", encoded);
        Assert.Equal(
            [
                ("base64url padded with '='", "-_-_-_-_-_-_-_-_-_-_AA=="),
                ("base64url one '=' appended", "-_-_-_-_-_-_-_-_-_-_AA="),
                ("base64url in the standard base64 alphabet", "+/+/+/+/+/+/+/+/+/+/AA"),
                ("base64url standard base64 with padding", "+/+/+/+/+/+/+/+/+/+/AA=="),
                ("base64url with a space in the middle", "-_-_-_-_-_- _-_-_-_-_AA"),
                ("base64url with a trailing line feed", "-_-_-_-_-_-_-_-_-_-_AA\n"),
                ("base64url with a leading tab", "\t-_-_-_-_-_-_-_-_-_-_AA"),
                ("base64url with CRLF line breaks every 16 characters", "-_-_-_-_-_-_-_-_\r\n-_-_AA"),
            ],
            mutations.Select(mutation => (mutation.Kind, Encoding.ASCII.GetString(mutation.Apply(Encoding.ASCII.GetBytes(encoded))))));
        Assert.Equal(Enumerable.Range(0, 8), mutations.Select(mutation => mutation.Iteration));
        Assert.All(mutations, mutation => Assert.Equal(0, mutation.Seed));
    }

    [Fact]
    public void Base64UrlReencodings_leaves_out_a_variant_that_would_not_change_the_value()
    {
        // Four characters both alphabets share: neither the alphabet, nor padding it as standard
        // base64, nor line breaks every 16 characters change it.
        Mutation[] mutations = [.. Mutator.Base64UrlReencodings("AAAA")];

        Assert.Equal(
            ["AAAA==", "AAAA=", "AA AA", "AAAA\n", "\tAAAA"],
            mutations.Select(mutation => Encoding.ASCII.GetString(mutation.Apply("AAAA"u8.ToArray()))));
        Assert.Equal(Enumerable.Range(0, 5), mutations.Select(mutation => mutation.Iteration));
    }

    [Theory]
    [InlineData(Sample)]
    [InlineData("""{"empty":"","none":null,"zero":0,"yes":true,"list":[],"object":{}}""")]
    [InlineData("""{ "spaced" : true , "nested" : { "inner" : null } }""")]
    public void JsonMembers_never_yields_the_document_it_was_given(string json)
    {
        string compact = JsonNode.Parse(json)!.ToJsonString();

        foreach (bool adding in new[] { false, true })
        {
            Mutation[] mutations = [.. Mutator.JsonMembers(json, adding)];
            string[] mutated = [.. mutations.Select(mutation => Encoding.UTF8.GetString(mutation.Apply(Encoding.UTF8.GetBytes(json))))];

            Assert.NotEmpty(mutations);
            Assert.DoesNotContain(json, mutated);
            Assert.DoesNotContain(compact, mutated);
        }
    }

    [Fact]
    public void CertificateExtensionEdits_makes_each_structural_edit_of_every_extension_and_of_the_list_and_each_changes_the_TBSCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=www.example.test", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: false));
        using X509Certificate2 certificate = request.CreateSelfSigned(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2026, 1, 8, 0, 0, 0, TimeSpan.Zero));
        byte[] tbs = ResignedCertificate.TbsOf(certificate.RawData);

        Mutation[] mutations = [.. CertificateExtensionEdits.Structural(tbs)];

        // Nine edits of each of the two extensions, then the list emptied and reversed.
        Assert.Equal((9 * 2) + 2, mutations.Length);
        Assert.Equal(Enumerable.Range(0, mutations.Length), mutations.Select(mutation => mutation.Iteration));
        Assert.StartsWith("extension 0 (2.5.29.19) ", mutations[0].Kind, StringComparison.Ordinal);
        Assert.StartsWith("extension 1 (2.5.29.15) ", mutations[9].Kind, StringComparison.Ordinal);
        Assert.Equal(["every extension removed", "extensions in reverse order"], mutations[^2..].Select(mutation => mutation.Kind));
        Assert.All(mutations, mutation => Assert.NotEqual(Convert.ToHexString(tbs), Convert.ToHexString(mutation.Apply(tbs))));
    }

    /// <summary>The mutations as text: seed, iteration, kind and the bytes each makes of the sample.</summary>
    private static string[] Run(IEnumerable<Mutation> mutations, byte[] sample) =>
        [.. mutations.Select(mutation => $"{mutation.Seed}/{mutation.Iteration} {mutation.Kind}: {Convert.ToHexString(mutation.Apply(sample))}")];
}
