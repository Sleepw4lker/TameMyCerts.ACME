using System.Text;
using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// The payload is what the Event Log service decodes by walking the manifest's template: a byte
/// out of place renders every later field as garbage. These pin the encoding of each type the
/// templates declare (<c>win:UnicodeString</c>, <c>win:Int32</c>, <c>win:Int64</c>, <c>win:Double</c>)
/// to the bytes the Windows documentation gives for it.
/// </summary>
public sealed class AuditPayloadEncodingTests
{
    private static byte[] Encode(Type type, object value) => AuditPayloadEncoding.Encode([type], [value]);

    [Fact]
    public void A_string_is_UTF_16_little_endian_ended_by_a_two_byte_null()
    {
        Assert.Equal([0x41, 0x00, 0x42, 0x00, 0x00, 0x00], Encode(typeof(string), "AB"));
    }

    [Fact]
    public void An_empty_string_is_the_null_alone()
    {
        Assert.Equal([0x00, 0x00], Encode(typeof(string), ""));
    }

    [Fact]
    public void A_character_outside_ASCII_takes_its_UTF_16_code_units()
    {
        // U+00E4 and, as a surrogate pair, U+1F512.
        Assert.Equal([0xE4, 0x00, 0x3D, 0xD8, 0x12, 0xDD, 0x00, 0x00], Encode(typeof(string), "ä\U0001F512"));
    }

    [Fact]
    public void An_int_is_four_bytes_little_endian()
    {
        Assert.Equal([0x78, 0x56, 0x34, 0x12], Encode(typeof(int), 0x12345678));
        Assert.Equal([0xFF, 0xFF, 0xFF, 0xFF], Encode(typeof(int), -1));
    }

    [Fact]
    public void A_long_is_eight_bytes_little_endian()
    {
        Assert.Equal([0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01], Encode(typeof(long), 0x0123456789ABCDEFL));
        Assert.Equal([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], Encode(typeof(long), -1L));
    }

    [Fact]
    public void A_double_is_the_eight_bytes_of_its_IEEE_754_value_little_endian()
    {
        // 42.5 is 0x4045400000000000.
        Assert.Equal([0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x45, 0x40], Encode(typeof(double), 42.5));
    }

    [Fact]
    public void Fields_follow_one_another_in_order_with_no_padding_or_length_prefix()
    {
        byte[] payload = AuditPayloadEncoding.Encode([typeof(string), typeof(int), typeof(string), typeof(long), typeof(double)], ["a", 1, "", 2L, 0.0]);

        Assert.Equal(
            [
                0x61, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x00, 0x00,
                0x00, 0x00,
                0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            payload);
    }

    [Fact]
    public void An_event_without_fields_has_an_empty_payload()
    {
        Assert.Empty(AuditPayloadEncoding.Encode([], []));
    }

    [Fact]
    public void The_encoding_knows_exactly_the_types_the_field_values_parse()
    {
        Assert.Equal(AuditFieldValues.SupportedTypes.OrderBy(type => type.Name), AuditPayloadEncoding.SupportedTypes.OrderBy(type => type.Name));
    }

    [Fact]
    public void Every_field_type_the_manifest_declares_is_one_the_encoding_writes_as_that_type()
    {
        string manifest = AuditChannelManifest.Generate(AuditChannel.DefaultResourceLibraryPath);
        Dictionary<Type, string> inTypes = new()
        {
            [typeof(string)] = "win:UnicodeString",
            [typeof(int)] = "win:Int32",
            [typeof(long)] = "win:Int64",
            [typeof(double)] = "win:Double",
        };

        foreach (AuditChannelEvent declared in AuditChannelSchema.Events)
        {
            string template = TemplateOf(manifest, declared.Name);
            string[] expected = [.. declared.FieldNames.Select((name, index) => $"<data name=\"{name}\" inType=\"{inTypes[declared.FieldTypes[index]]}\"/>")];

            Assert.Equal<IEnumerable<string>>(expected, [.. template.Split('\n').Select(line => line.Trim()).Where(line => line.StartsWith("<data ", StringComparison.Ordinal))]);
        }
    }

    [Fact]
    public void A_payload_of_every_event_has_the_size_its_template_implies()
    {
        foreach (AuditChannelEvent declared in AuditChannelSchema.Events)
        {
            object[] values = [.. declared.FieldTypes.Select(Sample)];
            int expected = declared.FieldTypes.Sum(type => type == typeof(string) ? (Encoding.Unicode.GetByteCount("ab") + 2) : type == typeof(double) ? 8 : System.Runtime.InteropServices.Marshal.SizeOf(type));

            Assert.Equal(expected, AuditPayloadEncoding.Encode(declared.FieldTypes, values).Length);
        }
    }

    private static object Sample(Type type) => type == typeof(string) ? "ab" : Activator.CreateInstance(type)!;

    private static string TemplateOf(string manifest, string eventName)
    {
        int start = manifest.IndexOf($"<template tid=\"{eventName}Args\">", StringComparison.Ordinal);
        int end = manifest.IndexOf("</template>", start, StringComparison.Ordinal);

        return manifest[start..end];
    }
}
