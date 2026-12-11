using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.DirectoryServices.Tests.Fakes;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// Seeded mutations of the security descriptors discovery reads from Active Directory: a Certificate
/// Template's and a Certification Authority's, each with object ACEs, damaged byte by byte, cut short
/// at every length, and with their offsets, ACL sizes, ACE counts, ACE sizes and SIDs corrupted. The
/// directory is trusted, so the threat is availability (#1023): the refresh completes, the damaged
/// object is skipped or judged as not granting Enroll with the defect logged, every other template and
/// Certification Authority in the same refresh is unaffected, and Enroll is never held where an
/// independent reading of the descriptor (<see cref="ReferenceEnrollCheck"/>) says it is not.
/// </summary>
public sealed class SecurityDescriptorMutationTests
{
    internal const string CaName = "CONTOSO-ISSUING-CA";
    private const string OtherCaName = "FABRIKAM-ISSUING-CA";
    internal const string TemplateName = "AcmeWebServer";
    private const string OtherTemplateName = "AcmeCodeSigning";

    private const string Enroll = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
    private const string AutoEnroll = "a05b8cc2-17bc-4802-a710-e7c15ab866a2";
    private const string TemplateClass = "e5209ca2-3bba-11d2-90cc-00c04fd91ab1";
    internal const string Identity = FakeEnrollmentIdentityToken.Sid;
    private const string Stranger = "S-1-5-21-1000-2000-3000-2222";
    private const string DomainAdmins = "S-1-5-21-1000-2000-3000-512";
    private const string DomainComputers = "S-1-5-21-1000-2000-3000-515";

    private static readonly DateTimeOffset s_now = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);
    internal static readonly IReadOnlySet<string> Token = new HashSet<string>(StringComparer.Ordinal) { Identity, "S-1-1-0", "S-1-5-11" };

    /// <summary>
    /// A template's descriptor as the console leaves it, with object ACEs of every shape: an
    /// inherit-only grant carrying both GUIDs, a deny to someone else, another extended right to
    /// everyone, the Enroll grant to the Enrollment Identity, and plain access entries.
    /// </summary>
    internal static readonly string TemplateGranting =
        $"O:{DomainAdmins}G:{DomainAdmins}D:PAI(OA;CIIO;CR;{Enroll};{TemplateClass};WD)(OD;;CR;{Enroll};;{Stranger})" +
        $"(OA;;CR;{AutoEnroll};;AU)(OA;;CR;{Enroll};;{Identity})(A;;RPLCLORC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{DomainAdmins})";

    /// <summary>The same, with a deny of Enroll to the Enrollment Identity before the grant: denied.</summary>
    internal static readonly string TemplateDenying =
        $"O:{DomainAdmins}G:{DomainAdmins}D:PAI(OA;CIIO;CR;{Enroll};{TemplateClass};WD)(OD;;CR;{Enroll};;{Identity})" +
        $"(OA;;CR;{AutoEnroll};;AU)(OA;;CR;{Enroll};;{Identity})(A;;RPLCLORC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{DomainAdmins})";

    /// <summary>A Certification Authority's object as the CA writes it: Request Certificates to Authenticated Users.</summary>
    internal static readonly string CaGranting =
        $"O:{DomainAdmins}G:{DomainAdmins}D:PAI(OA;;CR;{AutoEnroll};;{DomainComputers})(OA;;CR;{Enroll};;AU)" +
        $"(A;;RPLCLORC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{DomainAdmins})";

    /// <summary>The CA in maintenance mode, its Request Certificates permission denied to the Enrollment Identity first.</summary>
    internal static readonly string CaDenying =
        $"O:{DomainAdmins}G:{DomainAdmins}D:PAI(OD;;CR;{Enroll};;{Identity})(OA;;CR;{AutoEnroll};;{DomainComputers})(OA;;CR;{Enroll};;AU)" +
        $"(A;;RPLCLORC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{DomainAdmins})";

    public static TheoryData<string, string, int> Samples => new()
    {
        { "template", nameof(TemplateGranting), 11221 },
        { "template", nameof(TemplateDenying), 11222 },
        { "certification authority", nameof(CaGranting), 11223 },
        { "certification authority", nameof(CaDenying), 11224 },
    };

    [Theory]
    [MemberData(nameof(Samples))]
    public async Task A_mutated_security_descriptor_never_stops_the_refresh_never_grants_what_it_does_not_and_touches_nothing_else(
        string target,
        string sampleName,
        int seed)
    {
        byte[] sample = Sddl.Bytes(SampleNamed(sampleName));
        ReferenceVerdict unmutated = ReferenceEnrollCheck.Evaluate(sample, Token);
        Assert.NotEqual(ReferenceVerdict.Malformed, unmutated);

        MutationFindings findings = new();
        int granted = 0;
        int refused = 0;

        IEnumerable<Mutation> mutations = Mutator.Bytes(sample, seed, 400)
            .Concat(Mutator.Truncations(sample, sample.Length))
            .Concat(SecurityDescriptorMutator.Structure(sample));

        foreach (Mutation mutation in mutations)
        {
            byte[] mutated = mutation.Apply(sample);

            await findings.CheckAsync(mutation, mutated, async () =>
            {
                (string? violation, bool? enroll) = await JudgeAsync(target, mutated);

                granted += enroll is true ? 1 : 0;
                refused += enroll is not true ? 1 : 0;

                return violation;
            });
        }

        findings.AssertNone(minimum: 700);

        // Both outcomes are reached: mutations that leave Enroll granted show the run got past the
        // parser to the access check, not only to its refusals.
        Assert.True(granted > 20, $"Only {granted} mutated descriptors granted Enroll.");
        Assert.True(refused > 200, $"Only {refused} mutated descriptors were refused.");
    }

    /// <summary>
    /// A descriptor whose only grant of Enroll to the Enrollment Identity is a conditional
    /// (callback object) allow, beside a plain read grant to everyone authenticated. The server does
    /// not evaluate conditions, so the allow never grants; the descriptor is not malformed.
    /// </summary>
    private static byte[] GrantingEnrollOnlyUnderACondition()
    {
        RawAcl dacl = new(GenericAcl.AclRevisionDS, 2);
        dacl.InsertAce(0, new ObjectAce(
            AceFlags.None,
            AceQualifier.AccessAllowed,
            accessMask: 0x100,
            new SecurityIdentifier(Identity),
            ObjectAceFlags.ObjectAceTypePresent,
            new Guid(Enroll),
            Guid.Empty,
            isCallback: true,
            opaque: null));
        dacl.InsertAce(1, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, accessMask: 0x20094, new SecurityIdentifier("S-1-5-11"), isCallback: false, opaque: null));

        RawSecurityDescriptor descriptor = new(
            ControlFlags.DiscretionaryAclPresent | ControlFlags.SelfRelative,
            new SecurityIdentifier(DomainAdmins),
            new SecurityIdentifier(DomainAdmins),
            systemAcl: null,
            discretionaryAcl: dacl);
        byte[] binary = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(binary, 0);

        return binary;
    }

    [Fact]
    public async Task A_template_whose_only_grant_to_the_Enrollment_Identity_is_a_conditional_allow_is_carried_not_enrollable()
    {
        (DiscoveredCertificationAuthorityCatalog catalog, RecordingLogger<DiscoveredCertificationAuthorityCatalog> log) = await RefreshAsync(
            Sddl.GrantingEnrollToAuthenticatedUsers(),
            GrantingEnrollOnlyUnderACondition());

        CertificateTemplate template = Assert.Single(catalog.CertificationAuthorities[0].CertificateTemplates, template => template.Name == TemplateName);
        Assert.False(template.EnrollPermitted);
        Assert.False(Logged(log, "cannot be read in full"));
        Assert.Null(OthersUntouched(catalog, expectMutatedCaGranting: true));
    }

    [Fact]
    public async Task A_Certification_Authority_whose_only_grant_to_the_Enrollment_Identity_is_a_conditional_allow_does_not_grant()
    {
        (DiscoveredCertificationAuthorityCatalog catalog, RecordingLogger<DiscoveredCertificationAuthorityCatalog> log) = await RefreshAsync(
            GrantingEnrollOnlyUnderACondition(),
            Sddl.GrantingEnrollTo(Identity));

        Assert.False(catalog.CertificationAuthorities[0].EnrollPermitted);
        Assert.False(Logged(log, "cannot be read in full"));
        Assert.Null(OthersUntouched(catalog, expectMutatedCaGranting: null));
    }

    /// <summary>A sample's descriptor with one byte of its DACL, counted from the DACL's start, overwritten.</summary>
    internal static byte[] WithDaclByte(string sddl, int daclOffset, byte value)
    {
        byte[] descriptor = Sddl.Bytes(sddl);
        descriptor[BitConverter.ToInt32(descriptor, 16) + daclOffset] = value;

        return descriptor;
    }

    /// <summary>The template is carried on neither Certification Authority, the defect is logged, and everything else is served as before.</summary>
    internal static async Task AssertTemplateSkippedAsync(byte[] descriptor, string defect)
    {
        Assert.True(PlatformParses(descriptor));
        (DiscoveredCertificationAuthorityCatalog catalog, RecordingLogger<DiscoveredCertificationAuthorityCatalog> log) = await RefreshAsync(
            Sddl.GrantingEnrollToAuthenticatedUsers(),
            descriptor);

        Assert.All(catalog.CertificationAuthorities, certificationAuthority =>
            Assert.DoesNotContain(certificationAuthority.CertificateTemplates, template => template.Name == TemplateName));
        Assert.Null(OthersUntouched(catalog, expectMutatedCaGranting: true));
        Assert.True(
            Logged(log, $"The security descriptor of Certificate Template {TemplateName} cannot be read in full: it holds {defect}."),
            string.Join(Environment.NewLine, log.Entries.Select(entry => entry.Message)));
    }

    /// <summary>The Certification Authority is judged not to grant Enroll, the defect is logged, and everything else is served as before.</summary>
    internal static async Task AssertCertificationAuthorityNotGrantingAsync(byte[] descriptor, string defect)
    {
        Assert.True(PlatformParses(descriptor));
        (DiscoveredCertificationAuthorityCatalog catalog, RecordingLogger<DiscoveredCertificationAuthorityCatalog> log) = await RefreshAsync(
            descriptor,
            Sddl.GrantingEnrollTo(Identity));

        Assert.False(catalog.CertificationAuthorities[0].EnrollPermitted);
        Assert.Null(OthersUntouched(catalog, expectMutatedCaGranting: null));
        Assert.True(
            Logged(log, $"The security descriptor of Certification Authority {CaName} cannot be read in full: it holds {defect}."),
            string.Join(Environment.NewLine, log.Entries.Select(entry => entry.Message)));
    }

    /// <summary>
    /// The judge of the theory above: the mutated descriptor on the template or on the first
    /// Certification Authority, what is wrong with the refresh, or null, and whether Enroll was held.
    /// </summary>
    internal static Task<(string? Violation, bool? Enroll)> JudgeAsync(string target, byte[] mutated) =>
        target is "template" ? OnTemplateAsync(mutated) : OnCertificationAuthorityAsync(mutated);

    /// <summary>
    /// The template carries the mutated descriptor; a second template and a second Certification
    /// Authority, intact, are published beside it.
    /// </summary>
    private static async Task<(string? Violation, bool? Enroll)> OnTemplateAsync(byte[] mutated)
    {
        (DiscoveredCertificationAuthorityCatalog catalog, RecordingLogger<DiscoveredCertificationAuthorityCatalog> log) = await RefreshAsync(
            Sddl.GrantingEnrollToAuthenticatedUsers(),
            mutated);

        if (catalog.LastRefreshedAt != s_now)
        {
            return ("the refresh did not complete", null);
        }

        if (catalog.CertificationAuthorities.Count is not 2)
        {
            return ($"{catalog.CertificationAuthorities.Count} Certification Authorities were carried instead of 2", null);
        }

        string? untouched = OthersUntouched(catalog, expectMutatedCaGranting: true);

        if (untouched is not null)
        {
            return (untouched, null);
        }

        CertificateTemplate? onFirst = catalog.CertificationAuthorities[0].CertificateTemplates.SingleOrDefault(template => template.Name == TemplateName);
        CertificateTemplate? onSecond = catalog.CertificationAuthorities[1].CertificateTemplates.SingleOrDefault(template => template.Name == TemplateName);

        if ((onFirst is null) != (onSecond is null))
        {
            return ("the template was carried on one Certification Authority and not the other", null);
        }

        bool parses = PlatformParses(mutated);

        if (onFirst is null)
        {
            if (parses)
            {
                return Logged(log, $"The security descriptor of Certificate Template {TemplateName} cannot be read in full")
                    ? (null, false)
                    : ("the template was skipped although its descriptor parses, and no entry it cannot read was logged", null);
            }

            return Logged(log, $"The security descriptor of Certificate Template {TemplateName} could not be parsed")
                ? (null, false)
                : ("the template was skipped without the unparsable descriptor being logged", null);
        }

        if (!parses)
        {
            return ("the template was carried although its descriptor does not parse", null);
        }

        if (HoldsWhatTheCheckDoesNotRead(mutated))
        {
            return ("the template was carried although its DACL holds a revision or an entry type Windows refuses", null);
        }

        return onFirst.EnrollPermitted && !ReferenceGrants(mutated)
            ? ($"Enroll was granted on the template, which an independent reading of its descriptor finds {ReferenceEnrollCheck.Evaluate(mutated, Token)}", true)
            : (null, onFirst.EnrollPermitted);
    }

    /// <summary>Whether the independent reading grants Enroll; a callback allow, whose condition neither evaluates, never does.</summary>
    private static bool ReferenceGrants(byte[] descriptor) =>
        ReferenceEnrollCheck.Evaluate(descriptor, Token) is ReferenceVerdict.Granted;

    /// <summary>
    /// Whether the independent reading refuses the descriptor for its DACL revision or for an ACE
    /// type the platform's parser keeps unchecked: the shapes the platform reads and Windows does
    /// not, which discovery must hold malformed rather than evaluate (#1159).
    /// </summary>
    private static bool HoldsWhatTheCheckDoesNotRead(byte[] descriptor) =>
        ReferenceEnrollCheck.Evaluate(descriptor, Token, out ReferenceDefect defect) is ReferenceVerdict.Malformed
        && defect is ReferenceDefect.AclRevision or ReferenceDefect.AceType;

    /// <summary>The first Certification Authority carries the mutated descriptor; the second, and both templates, are intact.</summary>
    private static async Task<(string? Violation, bool? Enroll)> OnCertificationAuthorityAsync(byte[] mutated)
    {
        (DiscoveredCertificationAuthorityCatalog catalog, RecordingLogger<DiscoveredCertificationAuthorityCatalog> log) = await RefreshAsync(
            mutated,
            Sddl.GrantingEnrollTo(Identity));

        if (catalog.LastRefreshedAt != s_now)
        {
            return ("the refresh did not complete", null);
        }

        if (catalog.CertificationAuthorities.Count is not 2)
        {
            return ($"{catalog.CertificationAuthorities.Count} Certification Authorities were carried instead of 2", null);
        }

        string? untouched = OthersUntouched(catalog, expectMutatedCaGranting: null);

        if (untouched is not null)
        {
            return (untouched, null);
        }

        CertificationAuthority damaged = catalog.CertificationAuthorities[0];

        if (damaged.Name != CaName
            || !damaged.CertificateTemplates.Select(template => template.Name).SequenceEqual([TemplateName, OtherTemplateName])
            || !damaged.CertificateTemplates.All(template => template.EnrollPermitted))
        {
            return ("the Certification Authority's damage reached the templates it publishes", null);
        }

        if (!PlatformParses(mutated))
        {
            if (damaged.EnrollPermitted)
            {
                return ("Enroll was granted on a Certification Authority whose descriptor does not parse", true);
            }

            return Logged(log, $"The security descriptor of Certification Authority {CaName} could not be parsed")
                ? (null, false)
                : ("the unparsable descriptor of the Certification Authority was not logged", null);
        }

        if (HoldsWhatTheCheckDoesNotRead(mutated))
        {
            if (damaged.EnrollPermitted)
            {
                return ("Enroll was granted on a Certification Authority whose DACL holds a revision or an entry type Windows refuses", true);
            }

            return Logged(log, $"The security descriptor of Certification Authority {CaName} cannot be read in full")
                ? (null, false)
                : ("the entry of the Certification Authority's descriptor that cannot be read was not logged", null);
        }

        return damaged.EnrollPermitted && !ReferenceGrants(mutated)
            ? ($"Enroll was granted on the Certification Authority, which an independent reading of its descriptor finds {ReferenceEnrollCheck.Evaluate(mutated, Token)}", true)
            : (null, damaged.EnrollPermitted);
    }

    /// <summary>
    /// The intact template on both Certification Authorities, and the intact Certification Authority,
    /// read exactly as they would without the damage beside them.
    /// </summary>
    private static string? OthersUntouched(DiscoveredCertificationAuthorityCatalog catalog, bool? expectMutatedCaGranting)
    {
        CertificationAuthority other = catalog.CertificationAuthorities[1];

        if (other.Name != OtherCaName || !other.EnrollPermitted)
        {
            return "the intact Certification Authority was not carried granting Enroll";
        }

        if (expectMutatedCaGranting is true && !catalog.CertificationAuthorities[0].EnrollPermitted)
        {
            return "the Certification Authority beside the damaged template stopped granting Enroll";
        }

        foreach (CertificationAuthority certificationAuthority in catalog.CertificationAuthorities)
        {
            CertificateTemplate? intact = certificationAuthority.CertificateTemplates.SingleOrDefault(template => template.Name == OtherTemplateName);

            if (intact is null || !intact.EnrollPermitted || Servability.TemplateDefectOf(intact) is not null)
            {
                return $"the intact template on {certificationAuthority.Name} was not carried Servable";
            }
        }

        return null;
    }

    internal static async Task<(DiscoveredCertificationAuthorityCatalog, RecordingLogger<DiscoveredCertificationAuthorityCatalog>)> RefreshAsync(
        byte[] certificationAuthorityDescriptor,
        byte[] templateDescriptor)
    {
        FakeActiveDirectoryReader directory = new();
        directory.EnrollmentServices.Add(new EnrollmentServiceEntry(CaName, [TemplateName, OtherTemplateName], certificationAuthorityDescriptor));
        directory.EnrollmentServices.Add(new EnrollmentServiceEntry(OtherCaName, [TemplateName, OtherTemplateName], Sddl.GrantingEnrollToAuthenticatedUsers()));
        directory.CertificateTemplates.Add(TemplateEntries.Servable(TemplateName, templateDescriptor));
        directory.CertificateTemplates.Add(TemplateEntries.Servable(OtherTemplateName, Sddl.GrantingEnrollTo(Identity)));

        RecordingLogger<DiscoveredCertificationAuthorityCatalog> log = new();
        DiscoveredCertificationAuthorityCatalog catalog = new(
            directory,
            new FakeEnrollmentIdentityToken(),
            new FakeRequestAgentCertificateStore(),
            new FakeKeyAlgorithmSupport(),
            new CertificationAuthorityReachabilityMonitor(new FakeAuditSink(), new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System),
            new FakeTimeProvider(s_now),
            new FakeAuditSink(),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            log);

        await catalog.RefreshAsync(TestContext.Current.CancellationToken);

        return (catalog, log);
    }

    private static bool Logged(RecordingLogger<DiscoveredCertificationAuthorityCatalog> log, string text) =>
        log.Entries.Any(entry => entry.Level >= LogLevel.Error && entry.Message.Contains(text, StringComparison.Ordinal));

    /// <summary>Whether the platform's parser accepts the descriptor, whatever it throws when it does not.</summary>
    private static bool PlatformParses(byte[] descriptor)
    {
        try
        {
            _ = new RawSecurityDescriptor(descriptor, 0);
            return true;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return false;
        }
    }

    private static string SampleNamed(string name) => name switch
    {
        nameof(TemplateGranting) => TemplateGranting,
        nameof(TemplateDenying) => TemplateDenying,
        nameof(CaGranting) => CaGranting,
        _ => CaDenying,
    };
}
