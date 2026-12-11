using System.Text;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// Reads a payload the way the Event Log service does, by walking the template's types — written
/// separately from the encoder so that the two are not one statement of the layout — and fails
/// when bytes are left over.
/// </summary>
internal static class PayloadReader
{
    public static object[] Read(IReadOnlyList<Type> types, byte[] payload)
    {
        List<object> values = [];
        int offset = 0;

        foreach (Type type in types)
        {
            if (type == typeof(string))
            {
                int end = offset;
                while (BitConverter.ToUInt16(payload, end) != 0)
                {
                    end += 2;
                }

                values.Add(Encoding.Unicode.GetString(payload, offset, end - offset));
                offset = end + 2;
            }
            else if (type == typeof(int))
            {
                values.Add(BitConverter.ToInt32(payload, offset));
                offset += 4;
            }
            else if (type == typeof(long))
            {
                values.Add(BitConverter.ToInt64(payload, offset));
                offset += 8;
            }
            else
            {
                Assert.Equal(typeof(double), type);
                values.Add(BitConverter.ToDouble(payload, offset));
                offset += 8;
            }
        }

        Assert.Equal(payload.Length, offset);

        return [.. values];
    }
}
