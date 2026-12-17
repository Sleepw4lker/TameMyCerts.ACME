using System.Globalization;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// Decides whether a token holds one of the two enrollment rights, Enroll or Autoenroll ([MS-CRTD]
/// 2.5.2), on a Certificate Template or a Certification Authority, by the normative MS-ADTS
/// access-check algorithm for control access rights (ADR 0017). Enroll is one and the same right on
/// both kinds of object (ADR 0061); Autoenroll is asked of a Certificate Template only (ADR 0123).
/// </summary>
/// <remarks>
/// <para>
/// The rules that a naive scan for an allow entry carrying the right's GUID gets wrong: the first
/// matching entry wins, so a deny before an allow denies; a control-access entry with no object
/// type grants every extended right, Enroll and Autoenroll included; and a descriptor with no DACL
/// at all grants. Inherit-only entries apply to children of the object and are skipped. The
/// algorithm is one, whichever right it is asked about.
/// </para>
/// <para>
/// It fails closed where it cannot know, and which side is closed depends on what the answer
/// decides. <see cref="IsGranted"/> asks whether Enroll is certainly held, because holding it makes
/// a template Servable: a conditional (callback) allow never grants, since its condition is not
/// evaluated, while a conditional deny denies; and a DACL holding anything it cannot read
/// (<see cref="DefectOf"/>) grants nothing. <see cref="MayBeGranted"/> asks whether a right may be
/// held, because holding Autoenroll makes a template not Servable: there a conditional allow
/// grants, a conditional deny is passed over as one that may not apply, and a DACL it cannot read
/// grants.
/// </para>
/// </remarks>
public static class EnrollAccessCheck
{
    /// <summary>The control access right GUID of Enroll (Certificate-Enrollment), which applies to <c>pKICertificateTemplate</c> and <c>pKIEnrollmentService</c> objects alike.</summary>
    public static readonly Guid EnrollRight = new("0e10c968-78fb-11d2-90d4-00c04f79dc55");

    /// <summary>The control access right GUID of Autoenroll (Certificate-AutoEnrollment) on a <c>pKICertificateTemplate</c> object ([MS-CRTD] 2.5.2).</summary>
    public static readonly Guid AutoenrollRight = new("a05b8cc2-17bc-4802-a710-e7c15ab866a2");

    /// <summary>RIGHT_DS_CONTROL_ACCESS: the access mask bit under which extended rights are granted.</summary>
    private const int ControlAccess = 0x100;

    /// <summary>
    /// GENERIC_ALL, which maps to every specific right and so carries control access. The directory
    /// maps generic bits to specific ones when it stores a descriptor, so a stored entry should never
    /// carry this — but the algorithm is defined over the mask it finds.
    /// </summary>
    private const int GenericAll = 0x10000000;

    /// <summary>ACL_REVISION: the lowest ACL revision Windows accepts, for entries without object types.</summary>
    private const byte AclRevision = 2;

    /// <summary>ACL_REVISION_DS: the highest ACL revision, and the lowest that may hold object entries.</summary>
    private const byte AclRevisionDS = 4;

    /// <summary>
    /// What in the descriptor's DACL this check cannot read, or null when it reads all of it: a
    /// revision outside 2 to 4, an object entry in a DACL below the directory service revision 4,
    /// or an entry the platform's parser keeps unread (a compound, resource attribute, mandatory
    /// label, scoped policy or process trust label entry, or a type no specification defines).
    /// </summary>
    /// <remarks>
    /// The platform's parser reads such descriptors where Windows refuses them. They are malformed,
    /// never evaluated around: passing over an entry that cannot be read is what would let a deny
    /// it holds give way to the allow after it (#1159).
    /// </remarks>
    /// <param name="securityDescriptor">The object's security descriptor, as the platform's parser read it.</param>
    /// <returns>The defect, worded to complete "it holds ...", or null.</returns>
    public static string? DefectOf(RawSecurityDescriptor securityDescriptor)
    {
        RawAcl? dacl = securityDescriptor.DiscretionaryAcl;

        if (dacl is null)
        {
            return null;
        }

        if (dacl.Revision is < AclRevision or > AclRevisionDS)
        {
            return string.Create(CultureInfo.InvariantCulture, $"a DACL of revision {dacl.Revision}");
        }

        foreach (GenericAce ace in dacl)
        {
            if (ace is not QualifiedAce)
            {
                return string.Create(CultureInfo.InvariantCulture, $"an entry of type 0x{(byte)ace.AceType:X2}");
            }

            if (ace is ObjectAce && dacl.Revision < AclRevisionDS)
            {
                return string.Create(CultureInfo.InvariantCulture, $"an object entry in a DACL of revision {dacl.Revision}");
            }
        }

        return null;
    }

    /// <summary>Whether the token certainly holds Enroll on the object the security descriptor protects.</summary>
    /// <param name="securityDescriptor">The object's security descriptor, owner, group and DACL.</param>
    /// <param name="token">Every SID in the token: the identity itself and its enabled groups.</param>
    /// <returns>
    /// True when the first entry that applies allows, or when there is no DACL at all; false
    /// whenever the DACL holds something this check cannot read (<see cref="DefectOf"/>).
    /// </returns>
    public static bool IsGranted(RawSecurityDescriptor securityDescriptor, IReadOnlySet<SecurityIdentifier> token) =>
        Evaluate(securityDescriptor, token, EnrollRight, mayBe: false);

    /// <summary>
    /// Whether the token may hold <paramref name="right"/> on the object the security descriptor
    /// protects: the question for a right whose holding excludes, where not knowing excludes too.
    /// </summary>
    /// <param name="securityDescriptor">The object's security descriptor, owner, group and DACL.</param>
    /// <param name="token">Every SID in the token: the identity itself and its enabled groups.</param>
    /// <param name="right">The control access right GUID asked about.</param>
    /// <returns>
    /// True when the first entry that applies allows, a conditional allow counted and a conditional
    /// deny passed over; when there is no DACL at all; and whenever the DACL holds something this
    /// check cannot read (<see cref="DefectOf"/>).
    /// </returns>
    public static bool MayBeGranted(RawSecurityDescriptor securityDescriptor, IReadOnlySet<SecurityIdentifier> token, Guid right) =>
        Evaluate(securityDescriptor, token, right, mayBe: true);

    /// <summary>
    /// The MS-ADTS access check for one control access right. A conditional entry, whose condition
    /// is not evaluated, is applied only where applying it is the closed side: its deny when the
    /// question is whether the right is certainly held, its allow when it is whether it may be.
    /// </summary>
    private static bool Evaluate(RawSecurityDescriptor securityDescriptor, IReadOnlySet<SecurityIdentifier> token, Guid right, bool mayBe)
    {
        if (securityDescriptor.DiscretionaryAcl is null)
        {
            return true;
        }

        if (DefectOf(securityDescriptor) is not null)
        {
            return mayBe;
        }

        // DefectOf has refused every entry that is not a qualified one.
        foreach (QualifiedAce ace in securityDescriptor.DiscretionaryAcl)
        {
            if (ace.AceFlags.HasFlag(AceFlags.InheritOnly)
                || ace.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied)
                || (ace.IsCallback && (ace.AceQualifier is AceQualifier.AccessAllowed) != mayBe))
            {
                continue;
            }

            if ((ace.AccessMask & (ControlAccess | GenericAll)) is 0 || !token.Contains(ace.SecurityIdentifier))
            {
                continue;
            }

            if (ace is ObjectAce objectAce
                && objectAce.ObjectAceFlags.HasFlag(ObjectAceFlags.ObjectAceTypePresent)
                && objectAce.ObjectAceType != right)
            {
                continue;
            }

            return ace.AceQualifier is AceQualifier.AccessAllowed;
        }

        return false;
    }
}
