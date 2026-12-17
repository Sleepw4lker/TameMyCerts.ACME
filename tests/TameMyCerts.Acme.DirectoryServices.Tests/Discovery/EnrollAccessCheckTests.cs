using System.Security.AccessControl;
using System.Security.Principal;
using TameMyCerts.Acme.DirectoryServices.Discovery;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// The Enroll check follows the normative MS-ADTS access-check algorithm (ADR 0017): first match
/// wins, a control-access entry without an object type grants every extended right, and an absent
/// DACL grants. A naive scan for an allow entry carrying the Enroll GUID both under- and
/// over-reports, so each rule is pinned by a descriptor written in SDDL.
/// </summary>
public sealed class EnrollAccessCheckTests
{
    private const string Enroll = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
    private const string Autoenroll = "a05b8cc2-17bc-4802-a710-e7c15ab866a2";

    private const string EnrollmentIdentity = "S-1-5-21-1000-2000-3000-1105";
    private const string GroupOfEnrollmentIdentity = "S-1-5-21-1000-2000-3000-515";
    private const string Stranger = "S-1-5-21-9000-9000-9000-1234";

    private static readonly IReadOnlySet<SecurityIdentifier> s_token = new HashSet<SecurityIdentifier>
    {
        new(EnrollmentIdentity),
        new(GroupOfEnrollmentIdentity),
        new("S-1-1-0"),
        new("S-1-5-11"),
    };

    private static bool IsGranted(string dacl) =>
        EnrollAccessCheck.IsGranted(new RawSecurityDescriptor("O:BAG:BA" + dacl), s_token);

    /// <summary>For the entries SDDL cannot express, or silently rewrites: a DACL built by hand.</summary>
    private static bool IsGranted(params GenericAce[] aces)
    {
        RawAcl dacl = new(GenericAcl.AclRevisionDS, aces.Length);

        for (int index = 0; index < aces.Length; index++)
        {
            dacl.InsertAce(index, aces[index]);
        }

        RawSecurityDescriptor descriptor = new(
            ControlFlags.DiscretionaryAclPresent,
            owner: null,
            group: null,
            systemAcl: null,
            discretionaryAcl: dacl);

        return EnrollAccessCheck.IsGranted(descriptor, s_token);
    }

    [Fact]
    public void Grants_when_the_descriptor_carries_no_DACL()
    {
        // MS-ADTS: a null DACL means no protection at all, so everyone is granted everything.
        Assert.True(IsGranted(""));
    }

    [Fact]
    public void Denies_when_the_DACL_is_present_but_empty()
    {
        Assert.False(IsGranted("D:"));
    }

    [Fact]
    public void Grants_an_Enroll_entry_for_the_Enrollment_Identity()
    {
        Assert.True(IsGranted($"D:(OA;;CR;{Enroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Grants_an_Enroll_entry_for_a_group_the_Enrollment_Identity_belongs_to()
    {
        Assert.True(IsGranted($"D:(OA;;CR;{Enroll};;{GroupOfEnrollmentIdentity})"));
    }

    [Fact]
    public void Denies_when_Enroll_is_granted_only_to_someone_else()
    {
        Assert.False(IsGranted($"D:(OA;;CR;{Enroll};;{Stranger})"));
    }

    [Fact]
    public void Ignores_an_entry_for_a_different_extended_right()
    {
        Assert.False(IsGranted($"D:(OA;;CR;{Autoenroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Grants_a_control_access_entry_with_no_object_type_because_it_covers_every_extended_right()
    {
        // SDDL rewrites an object entry with no GUIDs as a plain one, so the object entry the
        // algorithm is defined over is built by hand.
        Assert.True(IsGranted(new ObjectAce(
            AceFlags.None,
            AceQualifier.AccessAllowed,
            accessMask: 0x100,
            new SecurityIdentifier(EnrollmentIdentity),
            ObjectAceFlags.None,
            Guid.Empty,
            Guid.Empty,
            isCallback: false,
            opaque: null)));
    }

    [Fact]
    public void Grants_a_plain_allow_entry_carrying_control_access()
    {
        // Full Control as the ADCS console writes it: a non-object ACE whose mask includes
        // RIGHT_DS_CONTROL_ACCESS.
        Assert.True(IsGranted($"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Grants_a_generic_all_entry_because_it_maps_to_every_specific_right()
    {
        Assert.True(IsGranted($"D:(A;;GA;;;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Ignores_an_allow_entry_whose_mask_lacks_control_access()
    {
        // Read permission alone: the entry names the identity but not the right.
        Assert.False(IsGranted($"D:(A;;LCRPLORC;;;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Denies_when_a_deny_entry_precedes_the_allow_because_the_first_match_wins()
    {
        Assert.False(IsGranted($"D:(OD;;CR;{Enroll};;{GroupOfEnrollmentIdentity})(OA;;CR;{Enroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Grants_when_an_allow_entry_precedes_the_deny_because_the_first_match_wins()
    {
        // Canonical order puts denies first, so this descriptor is one the directory would not
        // normally hold — but the algorithm is defined over the order it finds, not the order it
        // expects, and evaluating it any other way would be a different algorithm.
        Assert.True(IsGranted($"D:(OA;;CR;{Enroll};;{EnrollmentIdentity})(OD;;CR;{Enroll};;{GroupOfEnrollmentIdentity})"));
    }

    [Fact]
    public void Denies_on_a_plain_deny_entry_carrying_control_access()
    {
        Assert.False(IsGranted($"D:(D;;CR;;;{EnrollmentIdentity})(OA;;CR;{Enroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Ignores_a_deny_entry_for_someone_else()
    {
        Assert.True(IsGranted($"D:(OD;;CR;{Enroll};;{Stranger})(OA;;CR;{Enroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Skips_an_inherit_only_entry_because_it_applies_to_children_not_to_this_object()
    {
        Assert.False(IsGranted($"D:(OA;IO;CR;{Enroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Skips_an_inherit_only_deny_and_keeps_looking()
    {
        Assert.True(IsGranted($"D:(OD;IO;CR;{Enroll};;{EnrollmentIdentity})(OA;;CR;{Enroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Ignores_an_object_entry_whose_mask_lacks_control_access()
    {
        // A property-write grant on a different attribute set: an object ACE, but not about
        // extended rights at all.
        Assert.False(IsGranted($"D:(OA;;WP;{Enroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Ignores_an_audit_entry_that_has_strayed_into_the_DACL()
    {
        // Only allow and deny entries take part in an access check; anything else is not about
        // access at all, whatever its mask says. SDDL refuses to put one here, so it is built by hand.
        Assert.False(IsGranted(new CommonAce(
            AceFlags.SuccessfulAccess,
            AceQualifier.SystemAudit,
            accessMask: 0x100,
            new SecurityIdentifier(EnrollmentIdentity),
            isCallback: false,
            opaque: null)));
    }

    [Fact]
    public void Ignores_an_object_entry_that_matches_only_by_inherited_object_type()
    {
        // The inherited-object-type GUID says which child classes inherit the entry; it is not the
        // right being granted.
        Assert.False(IsGranted($"D:(OA;;CR;{Autoenroll};{Enroll};{EnrollmentIdentity})"));
    }

    /// <summary>A descriptor whose DACL, of the given revision, holds the given entries in order.</summary>
    private static RawSecurityDescriptor Descriptor(byte revision, params GenericAce[] aces)
    {
        RawAcl dacl = new(revision, aces.Length);

        for (int index = 0; index < aces.Length; index++)
        {
            dacl.InsertAce(index, aces[index]);
        }

        return new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent, owner: null, group: null, systemAcl: null, discretionaryAcl: dacl);
    }

    private static CommonAce Allow(string sid) =>
        new(AceFlags.None, AceQualifier.AccessAllowed, accessMask: 0x100, new SecurityIdentifier(sid), isCallback: false, opaque: null);

    private static ObjectAce AllowEnroll(string sid) =>
        new(AceFlags.None, AceQualifier.AccessAllowed, accessMask: 0x100, new SecurityIdentifier(sid), ObjectAceFlags.ObjectAceTypePresent, new Guid(Enroll), Guid.Empty, isCallback: false, opaque: null);

    /// <summary>A conditional (callback) entry about Enroll; its condition, which the check does not evaluate, is left empty.</summary>
    private static GenericAce Conditional(AceQualifier qualifier, bool objectEntry, string sid) => objectEntry
        ? new ObjectAce(AceFlags.None, qualifier, accessMask: 0x100, new SecurityIdentifier(sid), ObjectAceFlags.ObjectAceTypePresent, new Guid(Enroll), Guid.Empty, isCallback: true, opaque: null)
        : new CommonAce(AceFlags.None, qualifier, accessMask: 0x100, new SecurityIdentifier(sid), isCallback: true, opaque: null);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_conditional_allow_never_grants_since_its_condition_is_not_evaluated(bool objectEntry)
    {
        RawSecurityDescriptor descriptor = Descriptor(4, Conditional(AceQualifier.AccessAllowed, objectEntry, EnrollmentIdentity));

        Assert.Null(EnrollAccessCheck.DefectOf(descriptor));
        Assert.False(EnrollAccessCheck.IsGranted(descriptor, s_token));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_conditional_deny_before_a_plain_allow_still_denies(bool objectEntry)
    {
        RawSecurityDescriptor descriptor = Descriptor(
            4,
            Conditional(AceQualifier.AccessDenied, objectEntry, EnrollmentIdentity),
            AllowEnroll(EnrollmentIdentity));

        Assert.False(EnrollAccessCheck.IsGranted(descriptor, s_token));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_plain_allow_beside_a_conditional_allow_still_grants(bool objectEntry)
    {
        RawSecurityDescriptor descriptor = Descriptor(
            4,
            Conditional(AceQualifier.AccessAllowed, objectEntry, EnrollmentIdentity),
            AllowEnroll(EnrollmentIdentity));

        Assert.True(EnrollAccessCheck.IsGranted(descriptor, s_token));
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void Reads_a_DACL_of_every_revision_Windows_accepts_for_plain_entries(byte revision)
    {
        RawSecurityDescriptor descriptor = Descriptor(revision, Allow(EnrollmentIdentity));

        Assert.Null(EnrollAccessCheck.DefectOf(descriptor));
        Assert.True(EnrollAccessCheck.IsGranted(descriptor, s_token));
    }

    [Fact]
    public void Reads_a_descriptor_without_a_DACL()
    {
        Assert.Null(EnrollAccessCheck.DefectOf(new RawSecurityDescriptor("O:BAG:BA")));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(5)]
    public void Refuses_a_DACL_of_a_revision_it_is_not_written_for(byte revision)
    {
        RawSecurityDescriptor descriptor = Descriptor(revision, Allow(EnrollmentIdentity));

        Assert.Equal($"a DACL of revision {revision}", EnrollAccessCheck.DefectOf(descriptor));
        Assert.False(EnrollAccessCheck.IsGranted(descriptor, s_token));
    }

    [Fact]
    public void Refuses_an_object_entry_in_a_DACL_below_the_directory_service_revision()
    {
        RawSecurityDescriptor descriptor = Descriptor(GenericAcl.AclRevision, Allow(Stranger), AllowEnroll(EnrollmentIdentity));

        Assert.Equal("an object entry in a DACL of revision 2", EnrollAccessCheck.DefectOf(descriptor));
        Assert.False(EnrollAccessCheck.IsGranted(descriptor, s_token));
    }

    [Theory]
    [InlineData(0x11)] // mandatory label
    [InlineData(0x12)] // resource attribute
    [InlineData(0x13)] // scoped policy
    [InlineData(0x14)] // process trust label
    [InlineData(0x15)] // undefined
    [InlineData(0xFF)] // undefined
    public void Refuses_an_entry_the_platform_keeps_unread_rather_than_passing_over_it(byte type)
    {
        RawSecurityDescriptor descriptor = Descriptor(
            GenericAcl.AclRevisionDS,
            new CustomAce((AceType)type, AceFlags.None, opaque: new byte[8]),
            AllowEnroll(EnrollmentIdentity));

        Assert.Equal($"an entry of type 0x{type:X2}", EnrollAccessCheck.DefectOf(descriptor));
        Assert.False(EnrollAccessCheck.IsGranted(descriptor, s_token));
    }

    /// <summary>Whether the token may hold Autoenroll under the DACL, written in SDDL (ADR 0123).</summary>
    private static bool MayAutoenroll(string dacl) =>
        EnrollAccessCheck.MayBeGranted(new RawSecurityDescriptor("O:BAG:BA" + dacl), s_token, EnrollAccessCheck.AutoenrollRight);

    private static bool MayAutoenroll(RawSecurityDescriptor descriptor) =>
        EnrollAccessCheck.MayBeGranted(descriptor, s_token, EnrollAccessCheck.AutoenrollRight);

    [Fact]
    public void The_Autoenroll_right_is_the_one_MS_CRTD_names()
    {
        Assert.Equal(new Guid(Autoenroll), EnrollAccessCheck.AutoenrollRight);
    }

    [Fact]
    public void Autoenroll_granted_to_the_Enrollment_Identity_may_be_held()
    {
        Assert.True(MayAutoenroll($"D:(OA;;CR;{Autoenroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Autoenroll_granted_to_a_group_of_the_Enrollment_Identity_may_be_held()
    {
        Assert.True(MayAutoenroll($"D:(OA;;CR;{Enroll};;{EnrollmentIdentity})(OA;;CR;{Autoenroll};;{GroupOfEnrollmentIdentity})"));
    }

    [Fact]
    public void Autoenroll_granted_only_to_someone_else_is_not_held()
    {
        Assert.False(MayAutoenroll($"D:(OA;;CR;{Enroll};;{EnrollmentIdentity})(OA;;CR;{Autoenroll};;{Stranger})"));
    }

    [Fact]
    public void Enroll_alone_is_not_Autoenroll()
    {
        Assert.False(MayAutoenroll($"D:(OA;;CR;{Enroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Every_extended_right_includes_Autoenroll()
    {
        // All Extended Rights, and Full Control, as the console writes them: no object type.
        Assert.True(MayAutoenroll(Descriptor(
            4,
            new ObjectAce(AceFlags.None, AceQualifier.AccessAllowed, 0x100, new SecurityIdentifier(EnrollmentIdentity), ObjectAceFlags.None, Guid.Empty, Guid.Empty, isCallback: false, opaque: null))));
        Assert.True(MayAutoenroll($"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{GroupOfEnrollmentIdentity})"));
    }

    [Fact]
    public void Generic_All_includes_Autoenroll()
    {
        Assert.True(MayAutoenroll($"D:(A;;GA;;;{EnrollmentIdentity})"));
    }

    [Fact]
    public void A_deny_of_every_extended_right_before_an_Autoenroll_allow_means_it_is_not_held()
    {
        Assert.False(MayAutoenroll($"D:(D;;CR;;;{EnrollmentIdentity})(OA;;CR;{Autoenroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void A_deny_of_Autoenroll_before_its_allow_means_it_is_not_held()
    {
        Assert.False(MayAutoenroll($"D:(OD;;CR;{Autoenroll};;{EnrollmentIdentity})(OA;;CR;{Autoenroll};;{GroupOfEnrollmentIdentity})"));
    }

    [Fact]
    public void An_inherit_only_Autoenroll_entry_is_skipped()
    {
        Assert.False(MayAutoenroll($"D:(OA;IO;CR;{Autoenroll};;{EnrollmentIdentity})"));
    }

    [Fact]
    public void Without_a_DACL_Autoenroll_may_be_held()
    {
        Assert.True(MayAutoenroll(""));
    }

    /// <summary>A conditional (callback) entry about Autoenroll; its condition is left empty.</summary>
    private static ObjectAce ConditionalAutoenroll(AceQualifier qualifier) =>
        new(AceFlags.None, qualifier, accessMask: 0x100, new SecurityIdentifier(EnrollmentIdentity), ObjectAceFlags.ObjectAceTypePresent, new Guid(Autoenroll), Guid.Empty, isCallback: true, opaque: null);

    private static ObjectAce AllowAutoenroll(string sid) =>
        new(AceFlags.None, AceQualifier.AccessAllowed, accessMask: 0x100, new SecurityIdentifier(sid), ObjectAceFlags.ObjectAceTypePresent, new Guid(Autoenroll), Guid.Empty, isCallback: false, opaque: null);

    [Fact]
    public void A_conditional_allow_of_Autoenroll_may_hold_since_its_condition_is_not_evaluated()
    {
        // The closed side of an exclusion is excluding: a condition that may hold may grant.
        Assert.True(MayAutoenroll(Descriptor(4, ConditionalAutoenroll(AceQualifier.AccessAllowed))));
    }

    [Fact]
    public void A_conditional_deny_of_Autoenroll_does_not_stop_the_allow_after_it()
    {
        // A condition that may not hold may not deny either, so the allow after it decides.
        Assert.True(MayAutoenroll(Descriptor(4, ConditionalAutoenroll(AceQualifier.AccessDenied), AllowAutoenroll(EnrollmentIdentity))));
        Assert.False(MayAutoenroll(Descriptor(4, ConditionalAutoenroll(AceQualifier.AccessDenied))));
    }

    [Fact]
    public void A_DACL_it_cannot_read_may_hold_Autoenroll()
    {
        RawSecurityDescriptor descriptor = Descriptor(5, Allow(Stranger));

        Assert.NotNull(EnrollAccessCheck.DefectOf(descriptor));
        Assert.True(MayAutoenroll(descriptor));
        Assert.False(EnrollAccessCheck.IsGranted(descriptor, s_token));
    }

    [Fact]
    public void Refuses_a_compound_entry_rather_than_passing_over_it()
    {
        RawSecurityDescriptor descriptor = Descriptor(
            GenericAcl.AclRevisionDS,
            new CompoundAce(AceFlags.None, accessMask: 0x100, CompoundAceType.Impersonation, new SecurityIdentifier(Stranger)),
            AllowEnroll(EnrollmentIdentity));

        Assert.Equal("an entry of type 0x04", EnrollAccessCheck.DefectOf(descriptor));
        Assert.False(EnrollAccessCheck.IsGranted(descriptor, s_token));
    }
}
