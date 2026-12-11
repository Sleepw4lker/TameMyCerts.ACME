using System.Buffers.Binary;

namespace TameMyCerts.Acme.Tests;

/// <summary>
/// Deterministic damage to the structure of a self-relative security descriptor (MS-DTYP 2.4.6),
/// where <see cref="Mutator.Bytes"/> only lands by chance: the header's revision, control flags and
/// offsets; the DACL's revision, size and ACE count; and for every ACE its type, flags and size,
/// an object ACE's object flags, and the revision and sub-authority count of the SID it names. Not
/// random; the seed is 0.
/// </summary>
/// <remarks>
/// Positions are read from the sample once, and each change overwrites the field where the sample
/// has it, so a change reproduces from its description alone.
/// </remarks>
public static class SecurityDescriptorMutator
{
    private const int HeaderLength = 20;
    private const int AclHeaderLength = 8;
    private const int DaclPresent = 0x0004;
    private const int SaclPresent = 0x0010;
    private const int SelfRelative = 0x8000;
    private const byte InheritOnly = 0x08;

    /// <summary>Every structural change this class knows for the sample.</summary>
    public static IEnumerable<Mutation> Structure(byte[] sample)
    {
        List<(string Kind, int Offset, byte[] Value)> changes = [];
        int length = sample.Length;
        int control = BinaryPrimitives.ReadUInt16LittleEndian(sample.AsSpan(2));

        foreach (byte revision in new byte[] { 0, 2, 0xFF })
        {
            changes.Add(($"descriptor revision set to {revision}", 0, [revision]));
        }

        foreach ((string name, int flags) in new[]
        {
            ("DACL present cleared", control & ~DaclPresent),
            ("SACL present set", control | SaclPresent),
            ("self-relative cleared", control & ~SelfRelative),
            ("every control flag set", 0xFFFF),
            ("no control flag set", 0),
        })
        {
            changes.Add(($"control flags: {name}", 2, U16(flags)));
        }

        foreach ((string field, int offset) in new[] { ("owner", 4), ("group", 8), ("SACL", 12), ("DACL", 16) })
        {
            int current = BinaryPrimitives.ReadInt32LittleEndian(sample.AsSpan(offset));

            foreach (uint value in new uint[] { 0, 1, 4, HeaderLength - 1, HeaderLength, (uint)length - 8, (uint)length - 1, (uint)length, (uint)length + 1, (uint)current + 2, (uint)current - 4, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF })
            {
                if (value != (uint)current)
                {
                    changes.Add(($"{field} offset {current} set to {value}", offset, U32(value)));
                }
            }
        }

        int dacl = BinaryPrimitives.ReadInt32LittleEndian(sample.AsSpan(16));

        if ((control & DaclPresent) is not 0 && dacl >= HeaderLength && dacl + AclHeaderLength <= length)
        {
            AddAcl(sample, dacl, changes);
        }

        for (int iteration = 0; iteration < changes.Count; iteration++)
        {
            (string kind, int offset, byte[] value) = changes[iteration];

            yield return new Mutation(0, iteration, kind, bytes => Overwrite(bytes, offset, value));
        }
    }

    private static void AddAcl(byte[] sample, int acl, List<(string Kind, int Offset, byte[] Value)> changes)
    {
        int size = BinaryPrimitives.ReadUInt16LittleEndian(sample.AsSpan(acl + 2));
        int count = BinaryPrimitives.ReadUInt16LittleEndian(sample.AsSpan(acl + 4));

        foreach (byte revision in new byte[] { 0, 1, 2, 3, 5, 0xFF })
        {
            changes.Add(($"DACL revision set to {revision}", acl, [revision]));
        }

        foreach (int value in new[] { 0, 1, AclHeaderLength - 1, AclHeaderLength, size - 4, size - 1, size + 1, size + 4, size + 32, 0xFFFF })
        {
            if (value != size && value >= 0)
            {
                changes.Add(($"DACL size {size} set to {value}", acl + 2, U16(value)));
            }
        }

        foreach (int value in new[] { 0, count - 1, count + 1, count * 2, 0xFFFF })
        {
            if (value != count && value >= 0)
            {
                changes.Add(($"DACL ACE count {count} set to {value}", acl + 4, U16(value)));
            }
        }

        int position = acl + AclHeaderLength;

        for (int ace = 0; ace < count && position + 4 <= Math.Min(acl + size, sample.Length); ace++)
        {
            AddAce(sample, ace, position, changes);
            position += BinaryPrimitives.ReadUInt16LittleEndian(sample.AsSpan(position + 2));
        }
    }

    private static void AddAce(byte[] sample, int ace, int position, List<(string Kind, int Offset, byte[] Value)> changes)
    {
        byte type = sample[position];
        byte flags = sample[position + 1];
        int size = BinaryPrimitives.ReadUInt16LittleEndian(sample.AsSpan(position + 2));

        // Every ACE type MS-DTYP 2.4.4.1 defines, and two it does not.
        for (int value = 0; value <= 0x15; value++)
        {
            if (value != type)
            {
                changes.Add(($"ACE {ace} type {type} set to {value}", position, [(byte)value]));
            }
        }

        changes.Add(($"ACE {ace} type {type} set to 255", position, [0xFF]));
        changes.Add(($"ACE {ace} inherit-only flag toggled", position + 1, [(byte)(flags ^ InheritOnly)]));
        changes.Add(($"ACE {ace} every flag set", position + 1, [0xFF]));

        foreach (int value in new[] { 0, 1, 3, 4, 8, size - 8, size - 4, size - 1, size + 1, size + 4, size + 32, 0xFFFF })
        {
            if (value != size && value >= 0)
            {
                changes.Add(($"ACE {ace} size {size} set to {value}", position + 2, U16(value)));
            }
        }

        bool isObjectAce = type is 0x05 or 0x06 or 0x07 or 0x08 or 0x0B or 0x0C or 0x0F or 0x10;
        int sid = position + 8;

        if (isObjectAce && position + 12 <= sample.Length)
        {
            int objectFlags = BinaryPrimitives.ReadInt32LittleEndian(sample.AsSpan(position + 8));

            foreach (uint value in new uint[] { 0, 1, 2, 3, 4, 0xFFFFFFFF })
            {
                if (value != (uint)objectFlags)
                {
                    changes.Add(($"ACE {ace} object flags {objectFlags} set to {value}", position + 8, U32(value)));
                }
            }

            sid = position + 12 + (16 * ((objectFlags & 1) + ((objectFlags >> 1) & 1)));
        }

        if (sid + 2 <= sample.Length)
        {
            int subAuthorities = sample[sid + 1];

            changes.Add(($"ACE {ace} SID revision set to 0", sid, [0]));
            changes.Add(($"ACE {ace} SID revision set to 2", sid, [2]));

            foreach (byte value in new byte[] { 0, (byte)(subAuthorities - 1), (byte)(subAuthorities + 1), 15, 16, 0xFF })
            {
                if (value != subAuthorities)
                {
                    changes.Add(($"ACE {ace} SID sub-authority count {subAuthorities} set to {value}", sid + 1, [value]));
                }
            }
        }
    }

    private static byte[] Overwrite(byte[] bytes, int offset, byte[] value)
    {
        if (offset + value.Length > bytes.Length)
        {
            return bytes;
        }

        byte[] mutated = (byte[])bytes.Clone();
        value.CopyTo(mutated, offset);

        return mutated;
    }

    private static byte[] U16(int value)
    {
        byte[] bytes = new byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes, (ushort)value);

        return bytes;
    }

    private static byte[] U32(uint value)
    {
        byte[] bytes = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);

        return bytes;
    }
}
