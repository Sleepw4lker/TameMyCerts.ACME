using System.Buffers.Binary;
using System.Text;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// Lays an Audit Event's field values out as the manifest's template declares them: in field
/// order, each in the encoding of its <c>inType</c>, with no padding and no length prefixes, because
/// the Event Log service decodes the payload by walking the template (ADR 0027).
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item><c>string</c> is <c>win:UnicodeString</c>: UTF-16, little endian, ended by a two-byte null. An empty string is the null alone.</item>
/// <item><c>int</c> is <c>win:Int32</c>: four bytes, little endian.</item>
/// <item><c>long</c> is <c>win:Int64</c>: eight bytes, little endian.</item>
/// <item><c>double</c> is <c>win:Double</c>: the eight bytes of the IEEE 754 value, little endian.</item>
/// </list>
/// A type outside this set throws: the same set as <see cref="AuditFieldValues"/> parses, so that a
/// field the provider could declare is a field the sink can write, and a test holds the two together.
/// </remarks>
public static class AuditPayloadEncoding
{
    private static readonly Dictionary<Type, Func<object, byte[]>> s_encoders = new()
    {
        [typeof(string)] = value => [.. Encoding.Unicode.GetBytes((string)value), 0, 0],
        [typeof(int)] = value => Little(sizeof(int), span => BinaryPrimitives.WriteInt32LittleEndian(span, (int)value)),
        [typeof(long)] = value => Little(sizeof(long), span => BinaryPrimitives.WriteInt64LittleEndian(span, (long)value)),
        [typeof(double)] = value => Little(sizeof(double), span => BinaryPrimitives.WriteDoubleLittleEndian(span, (double)value)),
    };

    /// <summary>The field types the encoding knows.</summary>
    public static IReadOnlyCollection<Type> SupportedTypes => s_encoders.Keys;

    /// <summary>The values, each unboxed to its declared type, as one contiguous payload.</summary>
    /// <param name="types">The declared type of each field, in order.</param>
    /// <param name="values">The value of each field, in the same order, of the declared type.</param>
    public static byte[] Encode(IReadOnlyList<Type> types, IReadOnlyList<object> values) =>
        [.. types.Zip(values, (type, value) => s_encoders[type](value)).SelectMany(bytes => bytes)];

    private static byte[] Little(int size, Action<Span<byte>> write)
    {
        byte[] bytes = new byte[size];
        write(bytes);

        return bytes;
    }
}
