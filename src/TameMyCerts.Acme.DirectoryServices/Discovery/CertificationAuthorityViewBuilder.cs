using System.Diagnostics.CodeAnalysis;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// Turns one read of Active Directory into the catalog's view: each Certification Authority with
/// the Certificate Templates it publishes, and for each template the facts servability and
/// template selection are decided from.
/// </summary>
/// <remarks>
/// <para>
/// A template whose security descriptor cannot be read is skipped and logged, never assumed
/// enrollable: an unreadable descriptor would otherwise be indistinguishable from an absent DACL,
/// and the absent DACL grants. A Certification Authority whose descriptor cannot be read is
/// carried, so that the Readiness Report can name each of its Published Templates, and judged as
/// not letting the Enrollment Identity request anything, for the same reason (ADR 0061).
/// </para>
/// <para>
/// A template object holding what only a hand edit of the directory leaves behind is a corrupted
/// object, not a configuration, and is skipped and logged the same way (ADR 0115): an OID that is
/// missing or not an object identifier, an extended key usage that is not one, an
/// <c>msPKI-RA-Application-Policies</c> that cannot be read, and a property set stating no key
/// algorithm. It is never served, and no other template is affected.
/// </para>
/// <para>
/// A Certificate Template is identified by its <c>msPKI-Cert-Template-OID</c> (ADR 0063), and this
/// is where the names the directory lists templates by — on a Certification Authority, and on a
/// successor's Superseded Templates — are resolved to the templates they name. One whose OID is
/// shared with another template is carried, so that the Readiness Report names it, and is not
/// Servable.
/// </para>
/// <para>
/// Names are matched case-insensitively, as a <c>cn</c> is. Two objects whose names collide that
/// way cannot both be carried, and Active Directory does not normally hold two; should it, the
/// second is skipped and logged rather than the whole view refused, since nothing addresses an
/// object by name from outside any more (ADR 0050).
/// </para>
/// </remarks>
internal static partial class CertificationAuthorityViewBuilder
{
    public static IReadOnlyList<CertificationAuthority> Build(
        ActiveDirectorySnapshot snapshot,
        IReadOnlySet<SecurityIdentifier> enrollmentIdentity,
        IReadOnlyList<RequestAgentCertificate> requestAgentCandidates,
        IKeyAlgorithmSupport keySupport,
        DateTime now,
        ILogger logger,
        DiscoveryConditionLog conditionLog)
    {
        List<DiscoveryCondition> conditions = [];

        // Null marks a template the directory holds but this view cannot carry, so that a
        // Certification Authority publishing it skips it silently: the reason was logged once, here.
        Dictionary<string, CertificateTemplate?> templates = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string> oids = OidsOf(snapshot.CertificateTemplates);
        Dictionary<string, int> holders = new(StringComparer.Ordinal);
        Dictionary<string, HashSet<string>> supersession = new(StringComparer.OrdinalIgnoreCase);

        // Stryker disable once Equality: a template with no OID is never carried, and no template's Superseded Templates hold an empty OID, so counting it adds no template to a supersession group
        foreach (string oid in oids.Values.Where(oid => oid.Length > 0))
        {
            holders[oid] = holders.GetValueOrDefault(oid) + 1;
        }

        foreach (CertificateTemplateEntry entry in snapshot.CertificateTemplates)
        {
            if (templates.ContainsKey(entry.CommonName))
            {
                LogCertificateTemplateCollision(logger, entry.CommonName);
                continue;
            }

            // Read for every template the view holds, served or not, so that a condition it names
            // holds whether or not the template can be carried.
            HashSet<string> superseded = SupersededOf(entry, oids, conditions);
            supersession.Add(entry.CommonName, superseded);

            CertificateTemplate? template = Interpret(entry, oids, superseded, enrollmentIdentity, requestAgentCandidates, keySupport, now, logger, conditions);

            if (template is not null && holders[template.Oid] > 1)
            {
                LogOidShared(logger, entry.CommonName, template.Oid);
                template = template with { OidShared = true };
            }

            templates.Add(entry.CommonName, template);
        }

        AddSupersessionCycles(supersession, oids, holders, conditions);

        List<CertificationAuthority> view = [];
        HashSet<string> certificationAuthorityNames = new(StringComparer.OrdinalIgnoreCase);

        foreach (EnrollmentServiceEntry entry in snapshot.EnrollmentServices)
        {
            if (!certificationAuthorityNames.Add(entry.CommonName))
            {
                LogCertificationAuthorityCollision(logger, entry.CommonName);
                continue;
            }

            bool isRoot = CertificationAuthorityCertificate.IsSelfSigned(entry.Certificates ?? []);

            if (isRoot)
            {
                // Stryker disable once String : the kind and the CA identify this condition; it names no template
                conditions.Add(new DiscoveryCondition(
                    DiscoveryConditionKind.IssuingCertificationAuthorityIsRoot,
                    entry.CommonName,
                    CertificateTemplate: string.Empty));
            }

            view.Add(new CertificationAuthority(
                entry.CommonName,
                EnrollPermitted: GrantsEnroll(entry, enrollmentIdentity, logger),
                Published(entry, templates, conditions))
            {
                IsRoot = isRoot,
                CertificateNotAfterUtc = CertificationAuthorityCertificate.ExpiryOf(entry.Certificates ?? []),
            });
        }

        // Only here, with the whole read behind it: what holds is compared with the read before, once.
        conditionLog.Report(conditions);

        return view;
    }

    /// <summary>
    /// Whether the Certification Authority lets the Enrollment Identity request certificates at all:
    /// Enroll on its own object, which the CA writes to the directory whenever its security changes.
    /// A descriptor that is absent, cannot be parsed or holds what the Enroll check cannot read is
    /// not granted, and says so in the Diagnostic Log on every refresh: a deny that cannot be read
    /// is the same deny.
    /// </summary>
    private static bool GrantsEnroll(EnrollmentServiceEntry entry, IReadOnlySet<SecurityIdentifier> enrollmentIdentity, ILogger logger)
    {
        if (!TryReadDescriptor(entry.SecurityDescriptor, out RawSecurityDescriptor? securityDescriptor, out DescriptorFault fault))
        {
            switch (fault)
            {
                case { Exception: { } exception }:
                    LogCertificationAuthoritySecurityDescriptorUnparsable(logger, exception, entry.CommonName);
                    break;
                case { Defect: { } defect }:
                    LogCertificationAuthoritySecurityDescriptorUnreadable(logger, entry.CommonName, defect);
                    break;
                default:
                    LogCertificationAuthoritySecurityDescriptorMissing(logger, entry.CommonName);
                    break;
            }

            return false;
        }

        return EnrollAccessCheck.IsGranted(securityDescriptor, enrollmentIdentity);
    }

    /// <summary>
    /// Reads an <c>nTSecurityDescriptor</c> value for the Enroll check, or returns false with why it
    /// cannot be read: absent, unparsable, or holding what <see cref="EnrollAccessCheck"/> cannot
    /// read. Each caller logs the fault in its own words, since a Certificate Template and a
    /// Certification Authority are judged apart (ADR 0061).
    /// </summary>
    private static bool TryReadDescriptor(
        byte[]? binaryForm,
        [NotNullWhen(true)] out RawSecurityDescriptor? securityDescriptor,
        out DescriptorFault fault)
    {
        fault = default;

        if (binaryForm is null)
        {
            securityDescriptor = null;
            return false;
        }

        if (!TryParseSecurityDescriptor(binaryForm, out securityDescriptor, out Exception? exception))
        {
            fault = new DescriptorFault(exception, Defect: null);
            return false;
        }

        if (EnrollAccessCheck.DefectOf(securityDescriptor) is { } defect)
        {
            fault = new DescriptorFault(Exception: null, defect);
            return false;
        }

        return true;
    }

    /// <summary>
    /// Why <see cref="TryReadDescriptor"/> could not read a security descriptor: the parser's
    /// exception when it could not be parsed, the defect when the Enroll check cannot read it, and
    /// neither when the directory returned none.
    /// </summary>
    private readonly record struct DescriptorFault(Exception? Exception, string? Defect);

    /// <summary>
    /// Parses an <c>nTSecurityDescriptor</c> value, or returns false with what the platform's
    /// parser threw: a descriptor that cannot be read is a fault of the one object that carries it,
    /// never of the whole refresh.
    /// </summary>
    /// <remarks>
    /// <see cref="RawSecurityDescriptor"/> does not report damage with one exception type. Seeded
    /// mutations of real descriptors, and ACEs of every type with random sizes and bodies, drew
    /// exactly these three: <see cref="ArgumentOutOfRangeException"/> for a header, SID or ACL that
    /// claims more bytes than there are, <see cref="ArgumentException"/> for an ACE whose binary
    /// form is invalid, and <see cref="IndexOutOfRangeException"/> for an object ACE cut off inside
    /// the GUIDs its flags announce. A descriptor that parses is walked by
    /// <see cref="EnrollAccessCheck"/> without throwing.
    /// </remarks>
    private static bool TryParseSecurityDescriptor(
        byte[] binaryForm,
        [NotNullWhen(true)] out RawSecurityDescriptor? securityDescriptor,
        [NotNullWhen(false)] out Exception? fault)
    {
        try
        {
            securityDescriptor = new RawSecurityDescriptor(binaryForm, 0);
            fault = null;
            return true;
        }
        catch (Exception exception) when (exception is ArgumentException or IndexOutOfRangeException)
        {
            securityDescriptor = null;
            fault = exception;
            return false;
        }
    }

    private static List<CertificateTemplate> Published(
        EnrollmentServiceEntry certificationAuthority,
        Dictionary<string, CertificateTemplate?> templates,
        List<DiscoveryCondition> conditions)
    {
        List<CertificateTemplate> published = [];

        foreach (string name in certificationAuthority.CertificateTemplates)
        {
            if (!templates.TryGetValue(name, out CertificateTemplate? template))
            {
                conditions.Add(new DiscoveryCondition(
                    DiscoveryConditionKind.PublishedTemplateMissing,
                    certificationAuthority.CommonName,
                    name));
                // Stryker disable once Statement : a missed lookup leaves null, which the check below skips
                continue;
            }

            if (template is not null)
            {
                published.Add(template);
            }
        }

        return published;
    }

    /// <summary>
    /// The OID of every Certificate Template the directory holds, by its name: the first object of
    /// a name only, as the view carries it, and empty for one whose OID is missing or is not an
    /// object identifier, which is skipped and logged when it is read.
    /// </summary>
    private static Dictionary<string, string> OidsOf(IReadOnlyList<CertificateTemplateEntry> entries)
    {
        Dictionary<string, string> oids = new(StringComparer.OrdinalIgnoreCase);

        foreach (CertificateTemplateEntry entry in entries)
        {
            if (oids.ContainsKey(entry.CommonName))
            {
                continue;
            }

            string oid = entry.Oid.Trim();

            if (oid.Length > CertificateTemplate.MaximumOidLength || !ApplicationPoliciesAttribute.IsObjectIdentifier(oid))
            {
                oid = string.Empty;
            }

            oids.Add(entry.CommonName, oid);
        }

        return oids;
    }

    /// <summary>
    /// The OIDs of the Certificate Templates a template names as superseded. A name no template in
    /// the directory carries — a template deleted, or a misspelled name — is passed over
    /// and logged; one whose template has no usable OID is passed over silently, since that
    /// template is skipped and logged for it already. Neither is a defect of this template, whose
    /// certificates issue as before.
    /// </summary>
    private static HashSet<string> SupersededOf(CertificateTemplateEntry entry, Dictionary<string, string> oids, List<DiscoveryCondition> conditions)
    {
        HashSet<string> superseded = new(StringComparer.Ordinal);

        foreach (string name in entry.SupersededTemplates)
        {
            if (!oids.TryGetValue(name, out string? oid))
            {
                conditions.Add(new DiscoveryCondition(
                    DiscoveryConditionKind.SupersededTemplateMissing,
                    CertificationAuthority: null,
                    entry.CommonName,
                    name));
            }
            else if (oid.Length > 0)
            {
                superseded.Add(oid);
            }
        }

        return superseded;
    }

    /// <summary>
    /// Adds a condition for every group of Certificate Templates that name each other, directly or
    /// round a longer cycle, among the templates they supersede: supersession says one template
    /// replaces another, so such a group is always a mistake. Selection does not undo it: each
    /// still drops the ones it names from a request it serves, and they all stay only when the
    /// request would then land on none of them, so which of them takes which requests is not what
    /// any one list says. Nothing else would tell the administrator.
    /// </summary>
    /// <remarks>
    /// Templates are told apart by their OID, as <see cref="CertificateTemplate.Supersedes"/> tells
    /// them apart, so one with no OID of its own takes no part, and a template naming itself is no
    /// edge at all. A group is a strongly connected set: one condition however many cycles run
    /// through it, keyed by its members' names in a fixed order, so that a refresh finding the same
    /// group finds the same condition.
    /// </remarks>
    private static void AddSupersessionCycles(
        Dictionary<string, HashSet<string>> supersession,
        Dictionary<string, string> oids,
        Dictionary<string, int> holders,
        List<DiscoveryCondition> conditions)
    {
        Dictionary<string, string> nameByOid = new(StringComparer.Ordinal);

        // Only a template with an OID of its own is told apart: holders counts no empty OID.
        foreach (string name in supersession.Keys)
        {
            if (holders.GetValueOrDefault(oids[name]) == 1)
            {
                nameByOid.Add(oids[name], name);
            }
        }

        Dictionary<string, List<string>> successors = new(StringComparer.OrdinalIgnoreCase);

        foreach (string name in nameByOid.Values)
        {
            List<string> superseded = [];

            foreach (string oid in supersession[name])
            {
                if (!string.Equals(oid, oids[name], StringComparison.Ordinal) && nameByOid.TryGetValue(oid, out string? other))
                {
                    superseded.Add(other);
                }
            }

            successors.Add(name, superseded);
        }

        // Tarjan's algorithm, visiting in name order so that the result does not depend on the
        // order the directory returned the templates in.
        Dictionary<string, int> order = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, int> lowest = new(StringComparer.OrdinalIgnoreCase);
        Stack<string> path = new();
        HashSet<string> onPath = new(StringComparer.OrdinalIgnoreCase);

        void Visit(string name)
        {
            order.Add(name, order.Count);
            lowest.Add(name, order[name]);
            path.Push(name);
            onPath.Add(name);

            foreach (string next in successors[name])
            {
                if (!order.TryGetValue(next, out int reached))
                {
                    Visit(next);
                    lowest[name] = Math.Min(lowest[name], lowest[next]);
                }
                else if (onPath.Contains(next))
                {
                    lowest[name] = Math.Min(lowest[name], reached);
                }
            }

            if (lowest[name] != order[name])
            {
                return;
            }

            List<string> members = [];
            string member;

            do
            {
                member = path.Pop();
                onPath.Remove(member);
                members.Add(member);
            }
            while (!string.Equals(member, name, StringComparison.OrdinalIgnoreCase));

            if (members.Count > 1)
            {
                conditions.Add(new DiscoveryCondition(
                    DiscoveryConditionKind.SupersessionCycle,
                    CertificationAuthority: null,
                    NamesOf(members)));
            }
        }

        // Stryker disable once Linq : any fixed order finds the same groups, each named in its own fixed order; it decides only which group is found first
        foreach (string name in successors.Keys.Order(StringComparer.OrdinalIgnoreCase))
        {
            if (!order.ContainsKey(name))
            {
                Visit(name);
            }
        }
    }

    /// <summary>The names, quoted, in a fixed order and joined as a sentence lists them: <c>'A', 'B' and 'C'</c>.</summary>
    private static string NamesOf(List<string> members)
    {
        string[] quoted = [.. members.Order(StringComparer.OrdinalIgnoreCase).Select(member => $"'{member}'")];

        return $"{string.Join(", ", quoted[..^1])} and {quoted[^1]}";
    }

    private static CertificateTemplate? Interpret(
        CertificateTemplateEntry entry,
        Dictionary<string, string> oids,
        HashSet<string> supersededTemplates,
        IReadOnlySet<SecurityIdentifier> enrollmentIdentity,
        IReadOnlyList<RequestAgentCertificate> requestAgentCandidates,
        IKeyAlgorithmSupport keySupport,
        DateTime now,
        ILogger logger,
        List<DiscoveryCondition> conditions)
    {
        // Every template-level Discovery condition must be evaluated before the early returns below:
        // it holds whether or not the template can be served, and a condition missing from the
        // observed set is logged as cleared.
        TimeSpan? renewalPeriod = null;

        if (PkiPeriod.TryDecode(entry.OverlapPeriod, out TimeSpan overlapPeriod))
        {
            renewalPeriod = overlapPeriod;
        }
        else
        {
            // Not a servability defect: certificates issue as before. Only the renewal advice
            // suffers, and it falls back to the last six hours before expiry.
            conditions.Add(new DiscoveryCondition(DiscoveryConditionKind.OverlapPeriodUnusable, CertificationAuthority: null, entry.CommonName));
        }

        if (!TryReadDescriptor(entry.SecurityDescriptor, out RawSecurityDescriptor? securityDescriptor, out DescriptorFault fault))
        {
            switch (fault)
            {
                case { Exception: { } exception }:
                    LogSecurityDescriptorUnparsable(logger, exception, entry.CommonName);
                    break;
                case { Defect: { } defect }:
                    LogSecurityDescriptorUnreadable(logger, entry.CommonName, defect);
                    break;
                default:
                    LogSecurityDescriptorMissing(logger, entry.CommonName);
                    break;
            }

            return null;
        }

        // What only a hand edit of the directory leaves behind is a corrupted object, not a
        // configuration: the template is skipped as one with an unreadable descriptor is, and the
        // value logged, rather than reported as a defect no console setting fixes (ADR 0115).
        if (oids[entry.CommonName].Length is 0)
        {
            if (entry.Oid.Trim().Length is 0)
            {
                LogOidMissing(logger, entry.CommonName);
            }
            else
            {
                LogOidMalformed(logger, entry.CommonName, entry.Oid);
            }

            return null;
        }

        // Held to the dotted form as the template's OID and its application policies are, every
        // value that is not an object identifier logged, rather than matched against what no
        // certificate can carry.
        bool extendedKeyUsageMalformed = false;

        foreach (string usage in entry.ExtendedKeyUsages.Where(usage => !ApplicationPoliciesAttribute.IsObjectIdentifier(usage)))
        {
            LogExtendedKeyUsageMalformed(logger, entry.CommonName, usage);
            extendedKeyUsageMalformed = true;
        }

        if (extendedKeyUsageMalformed)
        {
            return null;
        }

        int schemaVersion = CertificateTemplateSchema.VersionOf(entry.SchemaVersion);
        bool usesLegacyProvider = CertificateTemplateSchema.UsesLegacyProvider(entry.PrivateKeyFlags);
        bool propertySet = CertificateTemplateSchema.WritesPropertySet(schemaVersion, entry.PrivateKeyFlags);

        // One read serves both: the policies a signature must carry and the key algorithm the
        // template issues for live in the same attribute. Unreadable, it yields neither.
        if (!ApplicationPoliciesAttribute.TryRead(
            entry.RequestAgentApplicationPolicies,
            propertySet,
            out IReadOnlySet<string>? requiredPolicies,
            out string? statedAlgorithm))
        {
            LogApplicationPoliciesUnreadable(logger, entry.CommonName);
            return null;
        }

        // The Certificate Templates console states the key algorithm in every property set it
        // writes. Older templates, and those asking for a legacy provider, state none in their
        // plain list, and are refused for what they are.
        if (propertySet && statedAlgorithm.Length is 0)
        {
            LogKeyAlgorithmNotStated(logger, entry.CommonName);
            return null;
        }

        TimeSpan? validityPeriod = null;

        if (PkiPeriod.TryDecode(entry.ExpirationPeriod, out TimeSpan expirationPeriod) && expirationPeriod > TimeSpan.Zero)
        {
            validityPeriod = expirationPeriod;
        }
        else
        {
            LogExpirationPeriodUnusable(logger, entry.CommonName);
        }

        return new CertificateTemplate(
            entry.CommonName,
            oids[entry.CommonName],
            entry.DisplayName,
            EnrollPermitted: EnrollAccessCheck.IsGranted(securityDescriptor, enrollmentIdentity),
            IsOfflineTemplate: (entry.CertificateNameFlags & CertificateTemplateFlags.EnrolleeSuppliesSubject) is not 0,
            RequiresManagerApproval: (entry.EnrollmentFlags & CertificateTemplateFlags.PendAllRequests) is not 0,
            MajorRevision: entry.Revision,
            OverlapPeriod: renewalPeriod,
            SchemaVersion: schemaVersion,
            UsesLegacyProvider: usesLegacyProvider,
            IsCertificationAuthorityTemplate: (entry.Flags
                & (CertificateTemplateFlags.IsCertificationAuthority | CertificateTemplateFlags.IsCrossCertificationAuthority)) is not 0,
            ExtendedKeyUsages: new HashSet<string>(entry.ExtendedKeyUsages, StringComparer.Ordinal),
            Key: KeyOf(statedAlgorithm, entry.MinimumKeySize, keySupport),
            RequestAgentSignature: SignatureOf(entry, requiredPolicies, requestAgentCandidates, now),
            SupersededTemplates: supersededTemplates,
            ValidityPeriod: validityPeriod)
        {
            // The descriptor read for Enroll answers this too; only a readable one reaches here.
            AutoenrollPermitted = EnrollAccessCheck.MayBeGranted(securityDescriptor, enrollmentIdentity, EnrollAccessCheck.AutoenrollRight),
            ExistingCertificateSuppliesSubject =
                (entry.CertificateNameFlags & CertificateTemplateFlags.OldCertificateSuppliesSubjectAndAltName) is not 0,
        };
    }

    /// <summary>The key the template issues for, as the property states it and as this host can verify it.</summary>
    private static TemplateKeyRequirement KeyOf(string statedAlgorithm, int minimumKeySize, IKeyAlgorithmSupport keySupport)
    {
        KeyAlgorithm? algorithm = KeyAlgorithms.FromTemplateName(statedAlgorithm);

        return new TemplateKeyRequirement(
            statedAlgorithm,
            algorithm,
            minimumKeySize,
            VerifiableOnThisHost: algorithm is not KeyAlgorithm value || keySupport.CanVerify(value));
    }

    /// <summary>
    /// What the template demands of a signature — its application policies and its issuance
    /// policies — and which Request Agent Certificate can give it one. A template demanding none
    /// is not matched against the store at all.
    /// </summary>
    private static RequestAgentSignatureRequirement SignatureOf(
        CertificateTemplateEntry entry,
        IReadOnlySet<string> requiredPolicies,
        IReadOnlyList<RequestAgentCertificate> requestAgentCandidates,
        DateTime now)
    {
        if (entry.RequestAgentSignatureCount <= 0)
        {
            return RequestAgentSignatureRequirement.None;
        }

        // msPKI-RA-Policies is a plain list in every schema version, and an identifier that is not
        // one can only fail to match, which refuses the template as surely as an unreadable list.
        return new RequestAgentSignatureRequirement(
            entry.RequestAgentSignatureCount,
            RequestAgentCertificateSelection.Choose(
                requestAgentCandidates,
                requiredPolicies,
                new HashSet<string>(entry.RequestAgentIssuancePolicies, StringComparer.Ordinal),
                now));
    }

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Certificate Template {CertificateTemplate} carries no msPKI-Cert-Template-OID. It is skipped, since " +
            "nothing it issued could be remembered by what identifies it.")]
    private static partial void LogOidMissing(ILogger logger, string certificateTemplate);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The msPKI-Cert-Template-OID of Certificate Template {CertificateTemplate} is '{Oid}', which is not an " +
            "object identifier. It is skipped, since nothing it issued could be remembered by what identifies it.")]
    private static partial void LogOidMalformed(ILogger logger, string certificateTemplate, string oid);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The pKIExtendedKeyUsage of Certificate Template {CertificateTemplate} holds '{ExtendedKeyUsage}', which is not " +
            "an object identifier. It is skipped, since no certificate could carry that extended key usage.")]
    private static partial void LogExtendedKeyUsageMalformed(ILogger logger, string certificateTemplate, string extendedKeyUsage);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Certificate Template {CertificateTemplate} carries msPKI-Cert-Template-OID {Oid}, which another " +
            "Certificate Template carries too. Neither is served until one of them is given an OID of its own.")]
    private static partial void LogOidShared(ILogger logger, string certificateTemplate, string oid);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Certificate Template {CertificateTemplate} collides with another Certificate Template of the same name, " +
            "compared case-insensitively. The second one is skipped.")]
    private static partial void LogCertificateTemplateCollision(ILogger logger, string certificateTemplate);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Certification Authority {CertificationAuthority} collides with another Certification Authority of the " +
            "same name, compared case-insensitively. The second one is skipped.")]
    private static partial void LogCertificationAuthorityCollision(ILogger logger, string certificationAuthority);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Active Directory returned no security descriptor for Certificate Template {CertificateTemplate}. " +
            "It is skipped rather than assumed enrollable.")]
    private static partial void LogSecurityDescriptorMissing(ILogger logger, string certificateTemplate);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The security descriptor of Certificate Template {CertificateTemplate} could not be parsed. " +
            "It is skipped rather than assumed enrollable.")]
    private static partial void LogSecurityDescriptorUnparsable(ILogger logger, Exception exception, string certificateTemplate);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The security descriptor of Certificate Template {CertificateTemplate} cannot be read in full: it holds {Defect}. " +
            "It is skipped rather than assumed enrollable.")]
    private static partial void LogSecurityDescriptorUnreadable(ILogger logger, string certificateTemplate, string defect);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Active Directory returned no security descriptor for Certification Authority {CertificationAuthority}. " +
            "It is judged as not letting this ACME Server request certificates rather than assumed to, so none of " +
            "the Certificate Templates it publishes is served there.")]
    private static partial void LogCertificationAuthoritySecurityDescriptorMissing(ILogger logger, string certificationAuthority);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The security descriptor of Certification Authority {CertificationAuthority} could not be parsed. " +
            "It is judged as not letting this ACME Server request certificates rather than assumed to, so none of " +
            "the Certificate Templates it publishes is served there.")]
    private static partial void LogCertificationAuthoritySecurityDescriptorUnparsable(ILogger logger, Exception exception, string certificationAuthority);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The security descriptor of Certification Authority {CertificationAuthority} cannot be read in full: it holds {Defect}. " +
            "It is judged as not letting this ACME Server request certificates rather than assumed to, so none of " +
            "the Certificate Templates it publishes is served there.")]
    private static partial void LogCertificationAuthoritySecurityDescriptorUnreadable(ILogger logger, string certificationAuthority, string defect);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The msPKI-RA-Application-Policies attribute of Certificate Template {CertificateTemplate} could not be " +
            "read. It is skipped, since neither the key algorithm it issues for nor the policies a signature must carry " +
            "are known, rather than matched against a guess.")]
    private static partial void LogApplicationPoliciesUnreadable(ILogger logger, string certificateTemplate);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The msPKI-RA-Application-Policies attribute of Certificate Template {CertificateTemplate} states no " +
            "key algorithm. It is skipped, since no CSR could be matched to it.")]
    private static partial void LogKeyAlgorithmNotStated(ILogger logger, string certificateTemplate);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Certificate Template {CertificateTemplate} carries no usable pKIExpirationPeriod. " +
            "Its Profile page leaves the validity period out.")]
    private static partial void LogExpirationPeriodUnusable(ILogger logger, string certificateTemplate);
}
