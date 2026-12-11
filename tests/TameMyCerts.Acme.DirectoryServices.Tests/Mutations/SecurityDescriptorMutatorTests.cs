using System.Buffers.Binary;
using TameMyCerts.Acme.DirectoryServices.Tests.Fakes;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Mutations;

/// <summary>
/// Self-tests of <see cref="SecurityDescriptorMutator"/>, which <c>SecurityDescriptorMutationTests</c>
/// otherwise trusts only through its minimum count: the same descriptor gives the same changes every
/// time; every change keeps the length, changes the descriptor, and overwrites one field of at most
/// four octets; the header, the DACL and every ACE are reached, an ACE's type and its SID's revision
/// at the offsets the descriptor has them, object flags only on an object ACE; a descriptor without
/// a DACL gets no DACL changes; and a change applied to a shorter input leaves it as it is.
/// </summary>
public sealed class SecurityDescriptorMutatorTests
{
    private const string Enroll = "0e10c968-78fb-11d2-90d4-00c04f79dc55";

    /// <summary>A DACL of a plain ACE (type 0, everyone) and an object ACE (type 5, Enroll to Authenticated Users).</summary>
    private static readonly byte[] s_sample = Sddl.Bytes($"O:BAG:BAD:(A;;GA;;;WD)(OA;;CR;{Enroll};;AU)");

    [Fact]
    public void The_same_descriptor_gives_the_same_changes_numbered_from_zero_with_seed_zero()
    {
        Mutation[] first = [.. SecurityDescriptorMutator.Structure(s_sample)];
        Mutation[] second = [.. SecurityDescriptorMutator.Structure(s_sample)];

        Assert.Equal(Run(first), Run(second));
        Assert.Equal(Enumerable.Range(0, first.Length), first.Select(mutation => mutation.Iteration));
        Assert.All(first, mutation => Assert.Equal(0, mutation.Seed));
    }

    [Fact]
    public void Every_change_keeps_the_length_changes_the_descriptor_and_overwrites_at_most_four_consecutive_octets()
    {
        foreach (Mutation mutation in SecurityDescriptorMutator.Structure(s_sample))
        {
            byte[] mutated = mutation.Apply(s_sample);
            int[] changed = [.. Enumerable.Range(0, s_sample.Length).Where(index => mutated[index] != s_sample[index])];

            Assert.Equal(s_sample.Length, mutated.Length);
            Assert.True(changed.Length > 0, $"{mutation.Kind} left the descriptor as it was.");
            Assert.True(changed[^1] - changed[0] < 4, $"{mutation.Kind} changed octets {string.Join(", ", changed)}.");
        }
    }

    [Fact]
    public void Reaches_the_header_the_DACL_and_every_field_of_every_ACE()
    {
        string[] kinds = [.. SecurityDescriptorMutator.Structure(s_sample).Select(mutation => mutation.Kind)];

        foreach (string prefix in new[]
        {
            "descriptor revision set to ", "control flags: ", "owner offset ", "group offset ", "SACL offset ", "DACL offset ",
            "DACL revision set to ", "DACL size ", "DACL ACE count ",
            "ACE 0 type 0 set to ", "ACE 0 inherit-only flag toggled", "ACE 0 every flag set", "ACE 0 size ", "ACE 0 SID revision set to ", "ACE 0 SID sub-authority count ",
            "ACE 1 type 5 set to ", "ACE 1 inherit-only flag toggled", "ACE 1 every flag set", "ACE 1 size ", "ACE 1 object flags 1 set to ", "ACE 1 SID revision set to ", "ACE 1 SID sub-authority count ",
        })
        {
            Assert.Contains(kinds, kind => kind.StartsWith(prefix, StringComparison.Ordinal));
        }

        // Only the object ACE has object flags, and there is no third ACE.
        Assert.DoesNotContain(kinds, kind => kind.StartsWith("ACE 0 object flags", StringComparison.Ordinal));
        Assert.DoesNotContain(kinds, kind => kind.StartsWith("ACE 2 ", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(0, 0, 8)]
    [InlineData(1, 5, 28)]
    public void Sets_an_ACE_to_every_type_MS_DTYP_defines_and_two_it_does_not_and_its_SID_revision_where_the_SID_is(int ace, int type, int sidOffset)
    {
        int dacl = BinaryPrimitives.ReadInt32LittleEndian(s_sample.AsSpan(16));
        int position = dacl + 8;

        for (int skipped = 0; skipped < ace; skipped++)
        {
            position += BinaryPrimitives.ReadUInt16LittleEndian(s_sample.AsSpan(position + 2));
        }

        Assert.Equal(type, s_sample[position]);
        Mutation[] types = [.. SecurityDescriptorMutator.Structure(s_sample).Where(mutation => mutation.Kind.StartsWith($"ACE {ace} type {type} set to ", StringComparison.Ordinal))];
        Mutation[] revisions = [.. SecurityDescriptorMutator.Structure(s_sample).Where(mutation => mutation.Kind.StartsWith($"ACE {ace} SID revision set to ", StringComparison.Ordinal))];

        Assert.Equal(
            [.. Enumerable.Range(0, 0x16).Where(value => value != type), 0xFF],
            types.Select(mutation => (int)mutation.Apply(s_sample)[position]));
        Assert.All(types, mutation => Assert.Equal(Without(s_sample, position), Without(mutation.Apply(s_sample), position)));

        Assert.Equal(1, s_sample[position + sidOffset]);
        Assert.Equal([0, 2], revisions.Select(mutation => (int)mutation.Apply(s_sample)[position + sidOffset]));
        Assert.All(revisions, mutation => Assert.Equal(Without(s_sample, position + sidOffset), Without(mutation.Apply(s_sample), position + sidOffset)));
    }

    [Fact]
    public void Sets_the_DACL_revision_and_ACE_count_where_the_DACL_has_them()
    {
        int dacl = BinaryPrimitives.ReadInt32LittleEndian(s_sample.AsSpan(16));
        var byKind = SecurityDescriptorMutator.Structure(s_sample)
            .GroupBy(mutation => mutation.Kind)
            .ToDictionary(group => group.Key, group => group.First().Apply(s_sample));

        Assert.Equal(2, BinaryPrimitives.ReadUInt16LittleEndian(s_sample.AsSpan(dacl + 4)));
        Assert.Equal(5, byKind["DACL revision set to 5"][dacl]);
        Assert.Equal(3, BinaryPrimitives.ReadUInt16LittleEndian(byKind["DACL ACE count 2 set to 3"].AsSpan(dacl + 4)));
        Assert.Equal(0xFFFFFFFF, BinaryPrimitives.ReadUInt32LittleEndian(byKind[$"DACL offset {dacl} set to 4294967295"].AsSpan(16)));
    }

    [Fact]
    public void A_descriptor_without_a_DACL_gets_no_DACL_or_ACE_changes()
    {
        byte[] sample = Sddl.Bytes("O:BAG:BA");

        Mutation[] mutations = [.. SecurityDescriptorMutator.Structure(sample)];

        Assert.NotEmpty(mutations);
        Assert.DoesNotContain(mutations, mutation => mutation.Kind.StartsWith("DACL revision", StringComparison.Ordinal)
            || mutation.Kind.StartsWith("DACL size", StringComparison.Ordinal)
            || mutation.Kind.StartsWith("DACL ACE count", StringComparison.Ordinal)
            || mutation.Kind.StartsWith("ACE ", StringComparison.Ordinal));
    }

    [Fact]
    public void A_change_applied_to_an_input_too_short_for_its_field_leaves_it_as_it_is()
    {
        byte[] shorter = s_sample[..2];

        Assert.All(SecurityDescriptorMutator.Structure(s_sample), mutation =>
        {
            byte[] mutated = mutation.Apply(shorter);

            // The descriptor revision is the one field two octets still hold.
            if (!mutation.Kind.StartsWith("descriptor revision", StringComparison.Ordinal))
            {
                Assert.Equal(Convert.ToHexString(shorter), Convert.ToHexString(mutated));
            }
        });
    }

    /// <summary>The changes as text: seed, iteration, kind and the bytes each makes of the sample.</summary>
    private static string[] Run(IEnumerable<Mutation> mutations) =>
        [.. mutations.Select(mutation => $"{mutation.Seed}/{mutation.Iteration} {mutation.Kind}: {Convert.ToHexString(mutation.Apply(s_sample))}")];

    /// <summary>The bytes with the octet at <paramref name="index"/> left out, to compare everything but it.</summary>
    private static string Without(byte[] bytes, int index) => Convert.ToHexString([.. bytes[..index], .. bytes[(index + 1)..]]);
}
