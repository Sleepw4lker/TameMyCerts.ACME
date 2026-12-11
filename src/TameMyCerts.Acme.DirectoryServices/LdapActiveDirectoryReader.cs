using System.Diagnostics.CodeAnalysis;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Principal;
using System.Text;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;

namespace TameMyCerts.Acme.DirectoryServices;

/// <summary>
/// Reads the Public Key Services container over LDAP.
/// </summary>
/// <remarks>
/// <para>
/// ADR 0017: the bind is Negotiate with signing on the standard port, not LDAPS. A SASL-signed
/// session satisfies <c>LDAPServerIntegrity=2</c> without Extended Protection for Authentication,
/// which .NET exposes no control over; the LDAPS path is governed by channel binding and could be
/// refused by a hardened domain with nothing here to configure. Do not "fix" this by switching to
/// LDAPS.
/// </para>
/// <para>
/// Every security-descriptor read attaches the SD flags control naming owner, group and DACL. The
/// default asks for the SACL too, which needs a privilege the Enrollment Identity does not hold —
/// and the failure mode is a silently empty DACL, not an error, which would make every Certificate
/// Template look unenrollable.
/// </para>
/// <para>
/// The server is left to the domain controller locator: a null host asks the locator for any
/// domain controller of the domain the Enrollment Identity belongs to.
/// </para>
/// <para>
/// The same bind is asked who it is (the "Who am I?" operation, RFC 4532), and that principal's
/// object is read by its SID for its <c>tokenGroups</c>: the Enroll check is evaluated against the
/// identity the directory sees, not the process token (ADR 0054). <see cref="EnrollmentIdentityResolver"/>
/// decides what is read. A failure of that part alone does not fail the read; it is returned as a
/// reason, and the catalog falls back to the process token.
/// </para>
/// <para>
/// Referrals are not chased. The containers read are in the configuration naming context, which
/// every domain controller holds, and the Enrollment Identity's object is read by its SID where the
/// bound domain controller holds it. A principal of a domain that domain controller does not hold is
/// reported as unresolved, and the process token stands in, which for a gMSA or domain user is a
/// domain logon's and carries its groups.
/// </para>
/// <para>
/// The three container searches (Enrollment Services, Certificate Templates, OIDs) are paged, as
/// ADSI pages by default: an unpaged search returning more entries than the domain controller's
/// <c>MaxPageSize</c> is refused with sizeLimitExceeded. The identity read is base-scoped and
/// returns one entry, so it is not.
/// </para>
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public sealed class LdapActiveDirectoryReader : IActiveDirectoryReader
{
    private const int LdapPort = 389;

    private const string EnrollmentServiceFilter = "(objectClass=pKIEnrollmentService)";
    private const string CertificateTemplateFilter = "(objectClass=pKICertificateTemplate)";

    // The forest's custom Application Policies (flags 3, ApplicationPolicyNames), the names of extended key usages.
    private const string ApplicationPolicyFilter = "(&(objectClass=msPKI-Enterprise-Oid)(flags=3))";

    private const string CommonName = "cn";
    private const string DisplayName = "displayName";
    private const string Flags = "flags";
    private const string ExtendedKeyUsage = "pKIExtendedKeyUsage";
    private const string MinimalKeySize = "msPKI-Minimal-Key-Size";
    private const string SupersedeTemplates = "msPKI-Supersede-Templates";
    private const string CertificateTemplateOid = "msPKI-Cert-Template-OID";
    private const string CertificateTemplates = "certificateTemplates";
    private const string CertificateNameFlag = "msPKI-Certificate-Name-Flag";
    private const string EnrollmentFlag = "msPKI-Enrollment-Flag";
    private const string Revision = "revision";
    private const string OverlapPeriod = "pKIOverlapPeriod";
    private const string ExpirationPeriod = "pKIExpirationPeriod";
    private const string SecurityDescriptor = "nTSecurityDescriptor";
    private const string CaCertificate = "cACertificate";
    private const string SchemaVersion = "msPKI-Template-Schema-Version";
    private const string RequestAgentSignatureCount = "msPKI-RA-Signature";
    private const string PrivateKeyFlag = "msPKI-Private-Key-Flag";
    private const string RequestAgentApplicationPolicies = "msPKI-RA-Application-Policies";
    private const string RequestAgentIssuancePolicies = "msPKI-RA-Policies";
    private const string ObjectSid = "objectSid";
    private const string TokenGroups = "tokenGroups";

    /// <summary>LDAP_SERVER_WHO_AM_I_OID: the "Who am I?" extended operation of RFC 4532, which Active Directory supports.</summary>
    private const string WhoAmIOid = "1.3.6.1.4.1.4203.1.11.3";

    // System.DirectoryServices.Protocols is synchronous; discovery is background work, so a pool
    // thread is the right place for it.
    /// <inheritdoc/>
    public Task<ActiveDirectorySnapshot> ReadAsync(CancellationToken cancellationToken) =>
        Task.Run(Read, cancellationToken);

    private static ActiveDirectorySnapshot Read()
    {
        using LdapConnection connection = new(
            new LdapDirectoryIdentifier(server: null, LdapPort),
            credential: null,
            AuthType.Negotiate);

        connection.SessionOptions.ProtocolVersion = 3;
        connection.SessionOptions.Signing = true;
        connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        connection.Bind();

        string configurationContext = ReadRootDseAttribute(connection, "configurationNamingContext");
        string publicKeyServices = $"CN=Public Key Services,CN=Services,{configurationContext}";

        (DirectoryPrincipal? enrollmentIdentity, string? unresolved) =
            EnrollmentIdentityResolver.Resolve(new LdapEnrollmentIdentityDirectory(connection));

        IReadOnlyList<SearchResultEntry> enrollmentServices = PagedContainerSearch(
            connection,
            $"CN=Enrollment Services,{publicKeyServices}",
            EnrollmentServiceFilter,
            SearchScope.OneLevel,
            [CommonName, CertificateTemplates, SecurityDescriptor, CaCertificate],
            WithoutSystemAcl());

        IReadOnlyList<SearchResultEntry> certificateTemplates = PagedContainerSearch(
            connection,
            $"CN=Certificate Templates,{publicKeyServices}",
            CertificateTemplateFilter,
            SearchScope.OneLevel,
            [
                CommonName,
                CertificateTemplateOid,
                DisplayName,
                Flags,
                ExtendedKeyUsage,
                MinimalKeySize,
                CertificateNameFlag,
                EnrollmentFlag,
                Revision,
                OverlapPeriod,
                ExpirationPeriod,
                SecurityDescriptor,
                SchemaVersion,
                RequestAgentSignatureCount,
                PrivateKeyFlag,
                RequestAgentApplicationPolicies,
                RequestAgentIssuancePolicies,
                SupersedeTemplates,
            ],
            WithoutSystemAcl());

        IReadOnlyList<EnterpriseOidEntry> enterpriseOids = ReadApplicationPolicies(connection, publicKeyServices);

        return new ActiveDirectorySnapshot(
            [
                .. enrollmentServices.Select(entry => new EnrollmentServiceEntry(
                    Text(entry, CommonName),
                    Strings(entry, CertificateTemplates),
                    Bytes(entry, SecurityDescriptor),
                    AllBytes(entry, CaCertificate)))
            ],
            [
                .. certificateTemplates.Select(entry => new CertificateTemplateEntry(
                    Text(entry, CommonName),
                    OptionalText(entry, CertificateTemplateOid),
                    OptionalText(entry, DisplayName),
                    Integer(entry, Flags),
                    Integer(entry, CertificateNameFlag),
                    Integer(entry, EnrollmentFlag),
                    Integer(entry, Revision),
                    Bytes(entry, OverlapPeriod),
                    Bytes(entry, SecurityDescriptor),
                    Integer(entry, SchemaVersion),
                    Integer(entry, RequestAgentSignatureCount),
                    Integer(entry, PrivateKeyFlag),
                    Strings(entry, RequestAgentApplicationPolicies),
                    Strings(entry, RequestAgentIssuancePolicies),
                    Strings(entry, ExtendedKeyUsage),
                    Integer(entry, MinimalKeySize),
                    Strings(entry, SupersedeTemplates),
                    Bytes(entry, ExpirationPeriod)))
            ],
            enrollmentIdentity,
            unresolved,
            enterpriseOids);
    }

    /// <summary>
    /// The application policies of the forest's OID container. The names only make extended key
    /// usages readable on the pages, so a container that cannot be read (no permission, a size
    /// limit) leaves them out rather than failing the discovery that Certificate Templates depend on.
    /// </summary>
    private static IReadOnlyList<EnterpriseOidEntry> ReadApplicationPolicies(LdapConnection connection, string publicKeyServices)
    {
        try
        {
            IReadOnlyList<SearchResultEntry> policies = PagedContainerSearch(
                connection,
                $"CN=OID,{publicKeyServices}",
                ApplicationPolicyFilter,
                SearchScope.OneLevel,
                [CertificateTemplateOid, DisplayName, Flags]);

            return
            [
                .. policies.Select(entry => new EnterpriseOidEntry(
                    OptionalText(entry, CertificateTemplateOid),
                    OptionalText(entry, DisplayName),
                    Integer(entry, Flags)))
            ];
        }
        catch (DirectoryOperationException)
        {
            return [];
        }
    }

    /// <summary>
    /// The requests <see cref="EnrollmentIdentityResolver"/> makes of the bind: the "Who am I?"
    /// operation, the translation of the name it answers with, and the read of the object.
    /// </summary>
    [ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
    private sealed class LdapEnrollmentIdentityDirectory(LdapConnection connection) : IEnrollmentIdentityDirectory
    {
        public string WhoAmI()
        {
            var answer = (ExtendedResponse)connection.SendRequest(new ExtendedRequest(WhoAmIOid));

            return Encoding.UTF8.GetString(answer.ResponseValue ?? []);
        }

        public SecurityIdentifier Translate(string accountName) =>
            (SecurityIdentifier)new NTAccount(accountName).Translate(typeof(SecurityIdentifier));

        public IReadOnlyList<PrincipalObject> Search(string baseDistinguishedName, SearchScope scope) =>
        [
            .. LdapActiveDirectoryReader.Search(connection, baseDistinguishedName, "(objectClass=*)", scope, [ObjectSid, TokenGroups])
                .Cast<SearchResultEntry>()
                .Select(entry => new PrincipalObject(
                    Bytes(entry, ObjectSid) is byte[] sid ? new SecurityIdentifier(sid, 0) : null,
                    [.. SecurityIdentifiers(entry, TokenGroups)])),
        ];
    }

    private static string ReadRootDseAttribute(LdapConnection connection, string attribute)
    {
        var response = (SearchResponse)connection.SendRequest(
            new SearchRequest(distinguishedName: null, "(objectClass=*)", SearchScope.Base, attribute));

        return Text(response.Entries[0], attribute);
    }

    /// <summary>
    /// The SD flags control every security-descriptor read attaches: owner, group and DACL, never
    /// the SACL, whose privilege the Enrollment Identity does not hold (see the class remarks).
    /// </summary>
    private static SecurityDescriptorFlagControl WithoutSystemAcl() =>
        new(SecurityMasks.Owner | SecurityMasks.Group | SecurityMasks.Dacl);

    private static SearchResultEntryCollection Search(
        LdapConnection connection,
        string container,
        string filter,
        SearchScope scope,
        string[] attributes,
        params DirectoryControl[] controls)
    {
        SearchRequest request = new(container, filter, scope, attributes);
        request.Controls.AddRange(controls);

        return ((SearchResponse)connection.SendRequest(request)).Entries;
    }

    /// <summary>
    /// A container search, paged so that Active Directory's <c>MaxPageSize</c> cannot refuse it
    /// with sizeLimitExceeded however many entries the container holds; <see cref="PagedSearch"/>
    /// follows the cookie.
    /// </summary>
    private static IReadOnlyList<SearchResultEntry> PagedContainerSearch(
        LdapConnection connection,
        string container,
        string filter,
        SearchScope scope,
        string[] attributes,
        params DirectoryControl[] controls)
    {
        PageResultRequestControl paging = new(PagedSearch.PageSize);
        SearchRequest request = new(container, filter, scope, attributes);
        request.Controls.AddRange(controls);
        request.Controls.Add(paging);

        return PagedSearch.ReadAll(cookie =>
        {
            paging.Cookie = cookie;
            var response = (SearchResponse)connection.SendRequest(request);

            return (
                response.Entries.Cast<SearchResultEntry>(),
                response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie);
        });
    }

    private static IEnumerable<SecurityIdentifier> SecurityIdentifiers(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute)
            ? entry.Attributes[attribute].GetValues(typeof(byte[])).Cast<byte[]>().Select(bytes => new SecurityIdentifier(bytes, 0))
            : [];

    private static string Text(SearchResultEntry entry, string attribute) =>
        (string)entry.Attributes[attribute][0];

    private static string OptionalText(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute) ? Text(entry, attribute) : string.Empty;

    private static IReadOnlyList<string> Strings(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute)
            ? [.. entry.Attributes[attribute].GetValues(typeof(string)).Cast<string>()]
            : [];

    private static int Integer(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute) ? int.Parse(Text(entry, attribute), CultureInfo.InvariantCulture) : 0;

    private static IReadOnlyList<byte[]> AllBytes(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute)
            ? [.. entry.Attributes[attribute].GetValues(typeof(byte[])).Cast<byte[]>()]
            : [];

    private static byte[]? Bytes(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute)
            ? entry.Attributes[attribute].GetValues(typeof(byte[])).Cast<byte[]>().FirstOrDefault()
            : null;
}
