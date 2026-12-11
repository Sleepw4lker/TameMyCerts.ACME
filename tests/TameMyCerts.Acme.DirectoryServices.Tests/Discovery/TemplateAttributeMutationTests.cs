using System.Buffers.Binary;
using System.Text;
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
/// Seeded mutations of the Certificate Template attributes discovery reads: the flags, the schema
/// version, revision, minimum key size and signature count, the two validity periods, the OID, and
/// the extended key usage, issuance policy, Superseded Templates and application policy lists, each
/// changed in its type (a value of another syntax, an integer out of range) and its length (a period
/// cut short, a list emptied or repeated). The refresh completes, the template is carried with every
/// fact read as the attribute says it or not at all, it is Servable only while every value it is
/// served on is well formed, an unreadable value is logged, and nothing else in the refresh changes.
/// A value only a hand edit leaves behind skips the template, with an Error line naming it (ADR 0115).
/// </summary>
public sealed class TemplateAttributeMutationTests
{
    private const string CaName = "CONTOSO-ISSUING-CA";
    private const string OtherCaName = "FABRIKAM-ISSUING-CA";
    private const string TemplateName = "AcmeWebServer";
    private const string OtherTemplateName = "AcmeCodeSigning";
    private const string SupersededName = "AcmeWebServerOld";
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    private const string PropertySet =
        "msPKI-RA-Application-Policies`PZPWSTR`1.3.6.1.4.1.311.20.2.1`msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`" +
        "msPKI-Hash-Algorithm`PZPWSTR`SHA256`msPKI-Key-Usage`DWORD`16777215`msPKI-Symmetric-Algorithm`PZPWSTR`3DES`";

    private static readonly DateTimeOffset s_now = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    /// <summary>The template every mutation starts from: Servable, with a value in every attribute the mutations reach.</summary>
    internal static CertificateTemplateEntry Sample() =>
        TemplateEntries.Servable(TemplateName, Sddl.GrantingEnrollToAuthenticatedUsers()) with
        {
            RequestAgentApplicationPolicies = [PropertySet],
            RequestAgentIssuancePolicies = ["1.3.6.1.4.1.311.21.8.1.1"],
            ExtendedKeyUsages = [ServerAuthentication, "1.3.6.1.5.5.7.3.2"],
            SupersededTemplates = [SupersededName],
        };

    /// <summary>Values of another syntax than the one the attribute holds, for the text and list attributes.</summary>
    private static readonly string[] s_otherSyntax =
    [
        "", " ", "*", "0", "-1", "42", "1", "1.", ".1", "1..2", "1.2.", "-1.2", "+1.2", "1.2 3", "1.2\0", "1.2\n",
        "１.２.３", "2.5.29.37.0", "O:BAG:BAD:(A;;CR;;;WD)", "CN=Other,CN=Certificate Templates,DC=contoso,DC=test",
        "{0e10c968-78fb-11d2-90d4-00c04f79dc55}", "RSA", "é", new string('1', 2000), "1." + string.Join('.', Enumerable.Repeat("4294967296", 60)),
    ];

    [Fact]
    public async Task A_mutated_template_attribute_never_stops_the_refresh_never_serves_a_misread_value_and_touches_nothing_else()
    {
        CertificateTemplateEntry sample = Sample();
        MutationFindings findings = new();
        int servable = 0;
        int refused = 0;

        foreach ((string attribute, byte[] encoded, IEnumerable<Mutation> mutations, Func<CertificateTemplateEntry, byte[], CertificateTemplateEntry> apply) in Attributes(sample))
        {
            foreach (Mutation mutation in mutations)
            {
                byte[] mutated = mutation.Apply(encoded);
                CertificateTemplateEntry entry = apply(sample, mutated);

                await findings.CheckAsync(mutation, mutated, async () =>
                {
                    (string? violation, bool? served) = await CheckAsync(entry);

                    servable += served is true ? 1 : 0;
                    refused += served is false ? 1 : 0;

                    return violation is null ? null : $"{attribute}: {violation}";
                });
            }
        }

        findings.AssertNone(minimum: 2000);

        Assert.True(servable > 300, $"Only {servable} mutated templates stayed Servable.");
        Assert.True(refused > 300, $"Only {refused} mutated templates were refused.");
    }

    /// <summary>Every attribute the mutations reach: its name, its sample as bytes, its mutations, and how mutated bytes go back into the template.</summary>
    private static IEnumerable<(string Attribute, byte[] Encoded, IEnumerable<Mutation> Mutations, Func<CertificateTemplateEntry, byte[], CertificateTemplateEntry> Apply)> Attributes(CertificateTemplateEntry sample)
    {
        int seed = 11225;

        foreach ((string name, int value, Func<CertificateTemplateEntry, int, CertificateTemplateEntry> set) in new (string, int, Func<CertificateTemplateEntry, int, CertificateTemplateEntry>)[]
        {
            ("flags", sample.Flags, (entry, value) => entry with { Flags = value }),
            ("msPKI-Certificate-Name-Flag", sample.CertificateNameFlags, (entry, value) => entry with { CertificateNameFlags = value }),
            ("msPKI-Enrollment-Flag", sample.EnrollmentFlags, (entry, value) => entry with { EnrollmentFlags = value }),
            ("msPKI-Private-Key-Flag", sample.PrivateKeyFlags, (entry, value) => entry with { PrivateKeyFlags = value }),
            ("msPKI-Template-Schema-Version", sample.SchemaVersion, (entry, value) => entry with { SchemaVersion = value }),
            ("revision", sample.Revision, (entry, value) => entry with { Revision = value }),
            ("msPKI-Minimal-Key-Size", sample.MinimumKeySize, (entry, value) => entry with { MinimumKeySize = value }),
            ("msPKI-RA-Signature", sample.RequestAgentSignatureCount, (entry, value) => entry with { RequestAgentSignatureCount = value }),
        })
        {
            byte[] encoded = Int32Bytes(value);

            yield return (
                name,
                encoded,
                Mutator.Bytes(encoded, seed++, 40).Concat(Integers()),
                (entry, mutated) => set(entry, ReadInt32(mutated)));
        }

        foreach ((string name, byte[] value, Func<CertificateTemplateEntry, byte[], CertificateTemplateEntry> set) in new (string, byte[], Func<CertificateTemplateEntry, byte[], CertificateTemplateEntry>)[]
        {
            ("pKIOverlapPeriod", sample.OverlapPeriod!, (entry, value) => entry with { OverlapPeriod = value }),
            ("pKIExpirationPeriod", sample.ExpirationPeriod!, (entry, value) => entry with { ExpirationPeriod = value }),
        })
        {
            yield return (
                name,
                value,
                Mutator.Bytes(value, seed++, 120).Concat(Mutator.Truncations(value, value.Length)).Concat(Periods()),
                set);
        }

        foreach ((string name, string value, Func<CertificateTemplateEntry, string, CertificateTemplateEntry> set) in new (string, string, Func<CertificateTemplateEntry, string, CertificateTemplateEntry>)[]
        {
            ("msPKI-Cert-Template-OID", sample.Oid, (entry, value) => entry with { Oid = value }),
            ("displayName", sample.DisplayName, (entry, value) => entry with { DisplayName = value }),
        })
        {
            yield return (
                name,
                Encoding.UTF8.GetBytes(value),
                Mutator.Text(value, seed++, 150).Concat(Replacements(s_otherSyntax)),
                (entry, mutated) => set(entry, Encoding.UTF8.GetString(mutated)));
        }

        // A list is mutated as its values joined by semicolons, so that the parts of a text
        // mutation are its values: repeated, swapped, removed, emptied.
        foreach ((string name, IReadOnlyList<string> value, Func<CertificateTemplateEntry, IReadOnlyList<string>, CertificateTemplateEntry> set) in new (string, IReadOnlyList<string>, Func<CertificateTemplateEntry, IReadOnlyList<string>, CertificateTemplateEntry>)[]
        {
            ("pKIExtendedKeyUsage", sample.ExtendedKeyUsages, (entry, value) => entry with { ExtendedKeyUsages = value }),
            ("msPKI-RA-Policies", sample.RequestAgentIssuancePolicies, (entry, value) => entry with { RequestAgentIssuancePolicies = value }),
            ("msPKI-Supersede-Templates", sample.SupersededTemplates, (entry, value) => entry with { SupersededTemplates = value }),
            ("msPKI-RA-Application-Policies", sample.RequestAgentApplicationPolicies, (entry, value) => entry with { RequestAgentApplicationPolicies = value }),
        })
        {
            string joined = string.Join(';', value);

            yield return (
                name,
                Encoding.UTF8.GetBytes(joined),
                Mutator.Text(joined, seed++, 200).Concat(ListReplacements(value)),
                (entry, mutated) => set(entry, ReadList(mutated)));
        }

        yield return (
            "msPKI-RA-Application-Policies (property set)",
            Encoding.UTF8.GetBytes(PropertySet),
            PropertySetChanges(PropertySet),
            (entry, mutated) => entry with { RequestAgentApplicationPolicies = ReadList(mutated) });
    }

    /// <summary>Integers at the edges, and every single bit, for a DWORD attribute.</summary>
    private static IEnumerable<Mutation> Integers()
    {
        int[] values = [0, 1, 2, 3, 4, 5, -1, int.MinValue, int.MaxValue, 0x7FFF, 0xFFFF, 0x10000];
        int iteration = 0;

        foreach (int value in values)
        {
            yield return new Mutation(0, iteration++, $"set to {value}", _ => Int32Bytes(value));
        }

        for (int bit = 0; bit < 32; bit++)
        {
            int flipped = bit;

            yield return new Mutation(0, iteration++, $"bit {flipped} flipped", bytes => Int32Bytes(ReadInt32(bytes) ^ (1 << flipped)));
        }
    }

    /// <summary>Periods of the right length that mean nothing usable, and the wrong lengths.</summary>
    private static IEnumerable<Mutation> Periods()
    {
        (string Kind, byte[] Value)[] values =
        [
            ("empty", []),
            ("zero", new byte[8]),
            ("positive", Int64Bytes(TimeSpan.FromDays(42).Ticks)),
            ("long.MinValue", Int64Bytes(long.MinValue)),
            ("long.MaxValue", Int64Bytes(long.MaxValue)),
            ("minus one tick", Int64Bytes(-1)),
            ("a thousand years and a tick", Int64Bytes(-(TimeSpan.FromDays(365_250).Ticks + 1))),
            ("ten thousand years", Int64Bytes(-TimeSpan.FromDays(3_652_500).Ticks)),
            ("sixteen bytes", [.. Int64Bytes(-TimeSpan.FromDays(42).Ticks), .. Int64Bytes(-TimeSpan.FromDays(42).Ticks)]),
            ("four bytes", Int32Bytes(-1)),
        ];

        for (int iteration = 0; iteration < values.Length; iteration++)
        {
            byte[] value = values[iteration].Value;

            yield return new Mutation(0, iteration, values[iteration].Kind, _ => value);
        }
    }

    private static IEnumerable<Mutation> Replacements(IEnumerable<string> values) =>
        values.Select((value, iteration) => new Mutation(0, iteration, $"replaced by '{Printable(value)}'", _ => Encoding.UTF8.GetBytes(value)));

    /// <summary>The list emptied, every value replaced by one of another syntax, one such value added, and the list made long.</summary>
    private static IEnumerable<Mutation> ListReplacements(IReadOnlyList<string> sample)
    {
        int iteration = 0;

        yield return new Mutation(0, iteration++, "emptied", _ => []);
        yield return new Mutation(0, iteration++, "a thousand values", _ => Encoding.UTF8.GetBytes(string.Join(';', Enumerable.Repeat(sample[0], 1000))));

        foreach (string value in s_otherSyntax.Where(value => !value.Contains(';', StringComparison.Ordinal)))
        {
            yield return new Mutation(0, iteration++, $"every value replaced by '{Printable(value)}'", _ => Encoding.UTF8.GetBytes(value));
            yield return new Mutation(0, iteration++, $"'{Printable(value)}' added", bytes => Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(bytes) + ";" + value));
        }
    }

    /// <summary>
    /// Changes to the property set's own grammar: each segment removed, repeated or emptied, each
    /// type token swapped for another syntax, the separators doubled or dropped, the value split.
    /// </summary>
    private static IEnumerable<Mutation> PropertySetChanges(string propertySet)
    {
        string[] segments = propertySet.Split('`');
        List<(string Kind, string Value)> changes = [];

        for (int index = 0; index < segments.Length - 1; index++)
        {
            List<string> removed = [.. segments];
            removed.RemoveAt(index);
            changes.Add(($"segment {index} removed", string.Join('`', removed)));

            List<string> repeated = [.. segments];
            repeated.Insert(index, segments[index]);
            changes.Add(($"segment {index} repeated", string.Join('`', repeated)));

            foreach (string replacement in new[] { "", " ", "DWORD", "PZPWSTR", "BINARY", "rsa", " RSA ", "ECDSA_P256", "ECDH_P384", "ML-DSA:65", "DH", "RSA\0", "1.2.3,x", "1.3.6.1.4.1.311.20.2.1, 1.2" })
            {
                string[] replaced = [.. segments];
                replaced[index] = replacement;
                changes.Add(($"segment {index} replaced by '{Printable(replacement)}'", string.Join('`', replaced)));
            }
        }

        changes.Add(("separators doubled", propertySet.Replace("`", "``", StringComparison.Ordinal)));
        changes.Add(("trailing separator dropped", propertySet.TrimEnd('`')));
        changes.Add(("property names in upper case", string.Join('`', segments.Select((segment, index) => index % 3 is 0 ? segment.ToUpperInvariant() : segment))));
        changes.Add(("split into two values after the first property", propertySet.Insert(propertySet.IndexOf("msPKI-Asymmetric", StringComparison.Ordinal), ";")));
        changes.Add(("listed twice", propertySet + ";" + propertySet));
        changes.Add(("listed twice with another algorithm", propertySet + ";" + propertySet.Replace("`RSA`", "`ECDSA_P256`", StringComparison.Ordinal)));

        for (int iteration = 0; iteration < changes.Count; iteration++)
        {
            string value = changes[iteration].Value;

            yield return new Mutation(0, iteration, changes[iteration].Kind, _ => Encoding.UTF8.GetBytes(value));
        }
    }

    internal static async Task<(string? Violation, bool? Served)> CheckAsync(CertificateTemplateEntry entry)
    {
        FakeActiveDirectoryReader directory = new();
        directory.EnrollmentServices.Add(new EnrollmentServiceEntry(CaName, [TemplateName, OtherTemplateName], Sddl.GrantingEnrollToAuthenticatedUsers()));
        directory.EnrollmentServices.Add(new EnrollmentServiceEntry(OtherCaName, [TemplateName, OtherTemplateName], Sddl.GrantingEnrollToAuthenticatedUsers()));
        directory.CertificateTemplates.Add(entry);
        directory.CertificateTemplates.Add(TemplateEntries.Servable(OtherTemplateName, Sddl.GrantingEnrollToAuthenticatedUsers()));
        directory.CertificateTemplates.Add(TemplateEntries.Servable(SupersededName, Sddl.GrantingEnrollToAuthenticatedUsers()));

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

        if (catalog.LastRefreshedAt != s_now)
        {
            return ("the refresh did not complete", null);
        }

        if (!catalog.CertificationAuthorities.Select(certificationAuthority => (certificationAuthority.Name, certificationAuthority.EnrollPermitted)).SequenceEqual([(CaName, true), (OtherCaName, true)]))
        {
            return ("the Certification Authorities were not both carried granting Enroll", null);
        }

        // A template holding what only a hand edit leaves behind is skipped, as one whose security
        // descriptor cannot be read is (ADR 0115): absent from the view, never served, and logged.
        string[]? skipped = SkipLines(entry);
        string[] carried = skipped is null ? [TemplateName, OtherTemplateName] : [OtherTemplateName];

        CertificateTemplate? previous = null;

        foreach (CertificationAuthority certificationAuthority in catalog.CertificationAuthorities)
        {
            if (!certificationAuthority.CertificateTemplates.Select(template => template.Name).SequenceEqual(carried))
            {
                return (skipped is null
                    ? $"{certificationAuthority.Name} did not carry both of its templates"
                    : $"{certificationAuthority.Name} carried a template it should have skipped", null);
            }

            CertificateTemplate intact = certificationAuthority.CertificateTemplates[^1];

            if (!intact.EnrollPermitted || Servability.TemplateDefectOf(intact) is not null)
            {
                return ($"the intact template on {certificationAuthority.Name} was not carried Servable", null);
            }

            if (skipped is not null)
            {
                continue;
            }

            CertificateTemplate damaged = certificationAuthority.CertificateTemplates[0];

            if (previous is not null && Servability.TemplateDefectOf(previous) != Servability.TemplateDefectOf(damaged))
            {
                return ("the mutated template was judged differently on the two Certification Authorities", null);
            }

            previous = damaged;
        }

        if (skipped is not null)
        {
            return skipped.All(line => Logs(log, LogLevel.Error, line))
                ? (null, false)
                : ("a skipped template was not logged", false);
        }

        CertificateTemplate template = previous!;

        return (ReadAsTheAttributesSay(entry, template) ?? Logged(entry, log) ?? ServedOnlyWhenWellFormed(entry, template), Servability.TemplateDefectOf(template) is null);
    }

    /// <summary>
    /// The Error lines that must name the template when an independent reading finds it holds what
    /// only a hand edit leaves behind, in the order discovery judges them; null when it is carried.
    /// </summary>
    private static string[]? SkipLines(CertificateTemplateEntry entry)
    {
        string oid = entry.Oid.Trim();

        if (oid.Length is 0)
        {
            return [$"Certificate Template {TemplateName} carries no msPKI-Cert-Template-OID."];
        }

        if (!IsObjectIdentifier(oid) || oid.Length > 128)
        {
            return [$"The msPKI-Cert-Template-OID of Certificate Template {TemplateName} is '{entry.Oid}', which is not an object identifier."];
        }

        string[] usages =
        [
            .. entry.ExtendedKeyUsages
                .Where(usage => !IsObjectIdentifier(usage))
                .Select(usage => $"The pKIExtendedKeyUsage of Certificate Template {TemplateName} holds '{usage}', which is not an object identifier."),
        ];

        if (usages.Length > 0)
        {
            return usages;
        }

        // MS-CRTD 2.23.2: a property set from schema version 3 on, unless a legacy provider is asked for.
        bool propertySet = Math.Max(entry.SchemaVersion, 1) >= 3 && (entry.PrivateKeyFlags & 0x100) is 0;

        if (!ReadApplicationPolicies(entry.RequestAgentApplicationPolicies, propertySet, out string algorithm))
        {
            return [$"The msPKI-RA-Application-Policies attribute of Certificate Template {TemplateName} could not be read."];
        }

        return propertySet && algorithm.Length is 0
            ? [$"The msPKI-RA-Application-Policies attribute of Certificate Template {TemplateName} states no key algorithm."]
            : null;
    }

    /// <summary>
    /// An independent reading of <c>msPKI-RA-Application-Policies</c>: a list of object identifiers
    /// separated by commas, or a property set of grave-accent separated triplets whose policies
    /// property is such a list and whose algorithm property, the last one written, states the key.
    /// </summary>
    private static bool ReadApplicationPolicies(IReadOnlyList<string> values, bool propertySet, out string algorithm)
    {
        algorithm = string.Empty;

        foreach (string value in values.Where(value => value.Length > 0))
        {
            if (!propertySet)
            {
                if (!IsPolicyList(value))
                {
                    return false;
                }

                continue;
            }

            List<string> segments = [.. value.Split('`')];

            if (segments[^1].Length is 0)
            {
                segments.RemoveAt(segments.Count - 1);
            }

            if (segments.Count % 3 is not 0)
            {
                return false;
            }

            for (int index = 0; index < segments.Count; index += 3)
            {
                if (string.Equals(segments[index], "msPKI-RA-Application-Policies", StringComparison.OrdinalIgnoreCase) && !IsPolicyList(segments[index + 2]))
                {
                    return false;
                }

                if (string.Equals(segments[index], "msPKI-Asymmetric-Algorithm", StringComparison.OrdinalIgnoreCase))
                {
                    algorithm = segments[index + 2].Trim();
                }
            }
        }

        return true;
    }

    private static bool IsPolicyList(string list) =>
        list.Split(',').Select(policy => policy.Trim()).Where(policy => policy.Length > 0).All(IsObjectIdentifier);

    /// <summary>Every fact the template carries is the attribute as an independent reading has it, or nothing.</summary>
    private static string? ReadAsTheAttributesSay(CertificateTemplateEntry entry, CertificateTemplate template)
    {
        if (!template.EnrollPermitted)
        {
            return "the template's Enroll permission changed with an attribute that is not its descriptor";
        }

        if (template.OverlapPeriod != Period(entry.OverlapPeriod, allowZero: true))
        {
            return $"the overlap period was read as {template.OverlapPeriod?.ToString() ?? "none"}, not {Period(entry.OverlapPeriod, allowZero: true)?.ToString() ?? "none"}";
        }

        if (template.ValidityPeriod != Period(entry.ExpirationPeriod, allowZero: false))
        {
            return $"the validity period was read as {template.ValidityPeriod?.ToString() ?? "none"}, not {Period(entry.ExpirationPeriod, allowZero: false)?.ToString() ?? "none"}";
        }

        if (template.IsOfflineTemplate != ((entry.CertificateNameFlags & 0x1) is not 0)
            || template.RequiresManagerApproval != ((entry.EnrollmentFlags & 0x2) is not 0)
            || template.IsCertificationAuthorityTemplate != ((entry.Flags & (0x80 | 0x800)) is not 0)
            || template.UsesLegacyProvider != ((entry.PrivateKeyFlags & 0x100) is not 0))
        {
            return "a flag was read from another bit than the one MS-CRTD defines";
        }

        if (template.MajorRevision != entry.Revision || template.SchemaVersion != Math.Max(entry.SchemaVersion, 1))
        {
            return "the revision or schema version was not read as it stands";
        }

        if (!template.ExtendedKeyUsages.SetEquals(entry.ExtendedKeyUsages))
        {
            return "the extended key usages were not read as the attribute lists them";
        }

        if (template.Oid != entry.Oid.Trim())
        {
            return $"the OID was read as '{template.Oid}', which the attribute does not hold";
        }

        if (template.Key.StatedAlgorithm.Length > 0
            && !entry.RequestAgentApplicationPolicies.Any(value => value.Contains(template.Key.StatedAlgorithm, StringComparison.Ordinal)))
        {
            return $"the key algorithm was read as '{template.Key.StatedAlgorithm}', which the attribute does not hold";
        }

        HashSet<string> carried = [entry.Oid.Trim(), TestOids.For(OtherTemplateName), TestOids.For(SupersededName)];

        return template.SupersededTemplates.All(carried.Contains)
            ? null
            : "a Superseded Template was resolved to an OID no template carries";
    }

    /// <summary>An overlap period that cannot be used is logged, naming the template.</summary>
    private static string? Logged(CertificateTemplateEntry entry, RecordingLogger<DiscoveredCertificationAuthorityCatalog> log) =>
        Period(entry.OverlapPeriod, allowZero: true) is null && !Logs(log, LogLevel.Warning, $"Certificate Template {TemplateName} carries no usable pKIOverlapPeriod")
            ? "the unusable overlap period was not logged"
            : null;

    /// <summary>Servable only while every value the template would be served on is well formed by an independent reading.</summary>
    private static string? ServedOnlyWhenWellFormed(CertificateTemplateEntry entry, CertificateTemplate template)
    {
        if (Servability.TemplateDefectOf(template) is not null)
        {
            return null;
        }

        string oid = entry.Oid.Trim();

        if (!IsObjectIdentifier(oid) || oid.Length > 128)
        {
            return $"Servable with the OID '{Printable(entry.Oid)}'";
        }

        // A template holding what only a hand edit leaves behind never gets here: CheckAsync has
        // already found it skipped.
        if (template.Key.Algorithm is null)
        {
            return "Servable without a key algorithm";
        }

        if (entry.SchemaVersion < 3 || (entry.CertificateNameFlags & 0x1) is 0 || (entry.EnrollmentFlags & 0x2) is not 0
            || (entry.Flags & (0x80 | 0x800)) is not 0 || (entry.PrivateKeyFlags & 0x100) is not 0)
        {
            return "Servable although a flag or the schema version rules it out";
        }

        return entry.RequestAgentSignatureCount > 0
            ? "Servable although it demands a signature no Request Agent Certificate can give"
            : null;
    }

    /// <summary>A PKI_PERIOD as MS-CRTD defines it: eight bytes, little-endian, negated, here no longer than a thousand years.</summary>
    private static TimeSpan? Period(byte[]? value, bool allowZero)
    {
        if (value is not { Length: 8 })
        {
            return null;
        }

        long negated = BinaryPrimitives.ReadInt64LittleEndian(value);

        if (negated > 0 || negated < -TimeSpan.FromDays(365_250).Ticks || (negated is 0 && !allowZero))
        {
            return null;
        }

        return TimeSpan.FromTicks(-negated);
    }

    /// <summary>Dotted decimal, two arcs or more, as ITU-T X.660 writes an object identifier.</summary>
    private static bool IsObjectIdentifier(string value)
    {
        string[] arcs = value.Split('.');

        return arcs.Length >= 2 && arcs.All(arc => arc.Length > 0 && arc.All(character => character is >= '0' and <= '9'));
    }

    private static bool Logs(RecordingLogger<DiscoveredCertificationAuthorityCatalog> log, LogLevel level, string text) =>
        log.Entries.Any(entry => entry.Level == level && entry.Message.Contains(text, StringComparison.Ordinal));

    internal static string[] ReadList(byte[] bytes) => bytes.Length is 0 ? [] : Encoding.UTF8.GetString(bytes).Split(';');

    private static byte[] Int32Bytes(int value)
    {
        byte[] bytes = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, value);

        return bytes;
    }

    private static byte[] Int64Bytes(long value)
    {
        byte[] bytes = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value);

        return bytes;
    }

    /// <summary>A DWORD from however many bytes a mutation left: missing high bytes are zero, extra ones are dropped.</summary>
    private static int ReadInt32(byte[] bytes)
    {
        byte[] padded = new byte[4];
        bytes.AsSpan(0, Math.Min(bytes.Length, 4)).CopyTo(padded);

        return BinaryPrimitives.ReadInt32LittleEndian(padded);
    }

    private static string Printable(string text) =>
        text.Length > 40 ? $"{text.Length} characters" : string.Concat(text.Select(character => character is < ' ' or > '~' ? $"\\u{(int)character:x4}" : character.ToString()));
}
