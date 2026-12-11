using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;

namespace TameMyCerts.Acme.Tests;

/// <summary>What <see cref="ReferenceEnrollCheck"/> makes of a security descriptor.</summary>
public enum ReferenceVerdict
{
    /// <summary>Well formed, and the first entry that applies allows Enroll, or there is no DACL.</summary>
    Granted,

    /// <summary>Well formed, and nothing allows Enroll before something denies it.</summary>
    Denied,

    /// <summary>Not a valid self-relative security descriptor.</summary>
    Malformed,
}

/// <summary>Why <see cref="ReferenceEnrollCheck"/> found a descriptor malformed.</summary>
public enum ReferenceDefect
{
    /// <summary>It did not.</summary>
    None,

    /// <summary>The header, an owner or group SID, or a SACL.</summary>
    Header,

    /// <summary>The DACL's revision is not one Windows accepts for the ACEs it holds.</summary>
    AclRevision,

    /// <summary>The DACL's size, its ACE count, or an ACE's size does not add up.</summary>
    Size,

    /// <summary>
    /// An ACE whose type is not one an access check knows (a compound ACE, a type MS-DTYP does not
    /// define, a resource attribute ACE), or one of the mandatory label, scoped policy or process
    /// trust label types whose body holds no SID.
    /// </summary>
    AceType,

    /// <summary>The body of an access or audit ACE: its object flags announce more than it holds, or its SID does not fit.</summary>
    AceBody,
}

/// <summary>
/// An independent reading of a binary security descriptor, written from MS-DTYP 2.4 and the
/// MS-ADTS control access check rather than with <see cref="System.Security.AccessControl"/>: the
/// oracle the mutation tests hold discovery to. It is at least as strict as Windows' own
/// validation (<c>IsValidSecurityDescriptor</c>), against which it was checked over every mutation
/// the tests make: whatever Windows refuses, it calls <see cref="ReferenceVerdict.Malformed"/>.
/// </summary>
public static class ReferenceEnrollCheck
{
    private static readonly Guid s_enroll = new("0e10c968-78fb-11d2-90d4-00c04f79dc55");

    private const int ControlAccess = 0x100;
    private const int GenericAll = 0x10000000;
    private const int DaclPresent = 0x0004;
    private const int SaclPresent = 0x0010;
    private const int SelfRelative = 0x8000;
    private const byte InheritOnly = 0x08;

    /// <summary>Whether a token holding <paramref name="token"/> (SIDs in string form) holds Enroll under <paramref name="descriptor"/>.</summary>
    public static ReferenceVerdict Evaluate(byte[] descriptor, IReadOnlySet<string> token) => Evaluate(descriptor, token, out _);

    /// <inheritdoc cref="Evaluate(byte[], IReadOnlySet{string})"/>
    /// <param name="descriptor">The descriptor in its self-relative binary form.</param>
    /// <param name="token">Every SID in the token.</param>
    /// <param name="defect">Why it is malformed, or <see cref="ReferenceDefect.None"/>.</param>
    public static ReferenceVerdict Evaluate(byte[] descriptor, IReadOnlySet<string> token, out ReferenceDefect defect)
    {
        defect = ReferenceDefect.Header;

        if (descriptor.Length < 20 || descriptor[0] != 1)
        {
            return ReferenceVerdict.Malformed;
        }

        int control = BinaryPrimitives.ReadUInt16LittleEndian(descriptor.AsSpan(2));

        if ((control & SelfRelative) is 0)
        {
            return ReferenceVerdict.Malformed;
        }

        uint owner = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(4));
        uint group = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(8));
        uint sacl = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(12));
        uint dacl = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(16));

        if ((owner is not 0 && !TryReadSid(descriptor, owner, descriptor.Length, out _))
            || (group is not 0 && !TryReadSid(descriptor, group, descriptor.Length, out _))
            || ((control & SaclPresent) is not 0 && sacl is not 0 && TryReadAcl(descriptor, sacl, out _) is not ReferenceDefect.None))
        {
            return ReferenceVerdict.Malformed;
        }

        defect = ReferenceDefect.None;

        // No DACL, present or not, grants everything.
        if ((control & DaclPresent) is 0 || dacl is 0)
        {
            return ReferenceVerdict.Granted;
        }

        defect = TryReadAcl(descriptor, dacl, out List<Ace>? aces);

        if (aces is null)
        {
            return ReferenceVerdict.Malformed;
        }

        foreach (Ace ace in aces)
        {
            // A callback allow (0x09, 0x0B) grants only under a condition this reference, like the
            // server, does not evaluate: it never grants. A callback deny (0x0A, 0x0C) denies.
            bool allows = ace.Type is 0x00 or 0x05;
            bool denies = ace.Type is 0x01 or 0x06 or 0x0A or 0x0C;

            if (!(allows || denies)
                || (ace.Flags & InheritOnly) is not 0
                || (ace.Mask & (ControlAccess | GenericAll)) is 0
                || !token.Contains(ace.Sid)
                || (ace.ObjectType is Guid objectType && objectType != s_enroll))
            {
                continue;
            }

            return allows ? ReferenceVerdict.Granted : ReferenceVerdict.Denied;
        }

        return ReferenceVerdict.Denied;
    }

    /// <summary>An ACL (MS-DTYP 2.4.5) and its ACEs (2.4.4), or why it is not one; <paramref name="aces"/> is null exactly when it is not.</summary>
    private static ReferenceDefect TryReadAcl(byte[] data, uint offset, out List<Ace>? aces)
    {
        aces = null;

        if (offset > (uint)data.Length - 8)
        {
            return ReferenceDefect.Size;
        }

        int start = (int)offset;
        byte revision = data[start];
        int size = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(start + 2));
        int count = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(start + 4));

        if (revision is < 2 or > 4)
        {
            return ReferenceDefect.AclRevision;
        }

        if (size < 8 || start + size > data.Length)
        {
            return ReferenceDefect.Size;
        }

        int end = start + size;
        int position = start + 8;
        List<Ace> read = [];

        for (int index = 0; index < count; index++)
        {
            if (position + 4 > end)
            {
                return ReferenceDefect.Size;
            }

            byte type = data[position];
            byte flags = data[position + 1];
            int aceSize = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(position + 2));

            if (aceSize < 4 || aceSize % 4 is not 0 || position + aceSize > end)
            {
                return ReferenceDefect.Size;
            }

            if (type is 0x04 or 0x12 or > 0x14)
            {
                return ReferenceDefect.AceType;
            }

            int aceEnd = position + aceSize;
            bool isObject = type is 0x05 or 0x06 or 0x07 or 0x08 or 0x0B or 0x0C or 0x0F or 0x10;

            if (isObject)
            {
                // Object ACEs need the directory service revision of an ACL.
                if (revision < 4)
                {
                    return ReferenceDefect.AclRevision;
                }

                if (position + 12 > aceEnd)
                {
                    return ReferenceDefect.AceBody;
                }

                int objectFlags = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(position + 8));
                int cursor = position + 12;
                Guid? objectType = null;

                if ((objectFlags & 1) is not 0)
                {
                    if (cursor + 16 > aceEnd)
                    {
                        return ReferenceDefect.AceBody;
                    }

                    objectType = new Guid(data.AsSpan(cursor, 16));
                    cursor += 16;
                }

                if ((objectFlags & 2) is not 0)
                {
                    cursor += 16;
                }

                if (!TryReadSid(data, (uint)cursor, aceEnd, out string? sid))
                {
                    return ReferenceDefect.AceBody;
                }

                read.Add(new Ace(type, flags, BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(position + 4)), sid, objectType));
            }
            else
            {
                if (position + 8 > aceEnd || !TryReadSid(data, (uint)position + 8, aceEnd, out string? sid))
                {
                    // The label and policy types are kept unread by the platform's parser.
                    return type is >= 0x11 ? ReferenceDefect.AceType : ReferenceDefect.AceBody;
                }

                read.Add(new Ace(type, flags, BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(position + 4)), sid, null));
            }

            position = aceEnd;
        }

        aces = read;

        return ReferenceDefect.None;
    }

    /// <summary>A SID (MS-DTYP 2.4.2.2) at <paramref name="offset"/>, which must end by <paramref name="end"/>, in its string form.</summary>
    private static bool TryReadSid(byte[] data, uint offset, int end, [NotNullWhen(true)] out string? sid)
    {
        sid = null;

        if (offset > (uint)end || end - (int)offset < 8)
        {
            return false;
        }

        int start = (int)offset;
        int subAuthorities = data[start + 1];

        if (data[start] != 1 || subAuthorities > 15 || start + 8 + (4 * subAuthorities) > end)
        {
            return false;
        }

        long authority = 0;

        for (int index = 2; index < 8; index++)
        {
            authority = (authority << 8) | data[start + index];
        }

        StringBuilder text = new("S-1-");
        text.Append(authority < 0x1_0000_0000
            ? authority.ToString(CultureInfo.InvariantCulture)
            : "0x" + authority.ToString("X12", CultureInfo.InvariantCulture));

        for (int index = 0; index < subAuthorities; index++)
        {
            text.Append('-').Append(BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(start + 8 + (4 * index))).ToString(CultureInfo.InvariantCulture));
        }

        sid = text.ToString();

        return true;
    }

    private sealed record Ace(byte Type, byte Flags, int Mask, string Sid, Guid? ObjectType);
}
