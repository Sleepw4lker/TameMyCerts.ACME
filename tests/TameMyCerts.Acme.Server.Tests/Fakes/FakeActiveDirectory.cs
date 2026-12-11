using System.Buffers.Binary;
using System.Security.AccessControl;
using System.Security.Principal;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for Active Directory and for the Enrollment Identity's token, together, because the
/// two only mean anything in combination: whether Enroll is held is a fact about a template's
/// security descriptor and a token, and a test states it as one fact about the template.
/// </summary>
public sealed class FakeActiveDirectory : IActiveDirectoryReader, IEnrollmentIdentityToken
{
    private const string EnrollRight = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
    private const string EnrollmentIdentitySid = "S-1-5-21-1000-2000-3000-1105";

    private const int EnrolleeSuppliesSubject = 0x1;
    private const int PendAllRequests = 0x2;
    private const int UseLegacyProvider = 0x100;

    private readonly List<EnrollmentServiceEntry> _enrollmentServices = [];
    private readonly List<CertificateTemplateEntry> _certificateTemplates = [];
    private readonly List<EnterpriseOidEntry> _enterpriseOids = [];

    /// <summary>The Enrollment Identity as the directory names it: the machine account of a host running as the Application Pool Identity.</summary>
    public const string EnrollmentIdentityAccount = @"CONTOSO\ACME01$";

    /// <summary>Set to make every read fail, the way an unreachable domain controller would.</summary>
    public Exception? Failure { get; set; }

    /// <summary>
    /// Set to make the directory unable to say who the bind is, so that the process token stands in
    /// for the Enroll check. The token this fake holds grants the same, so templates stay Servable.
    /// </summary>
    public string? EnrollmentIdentityUnresolved { get; set; }

    public IReadOnlySet<SecurityIdentifier> SecurityIdentifiers { get; } = new HashSet<SecurityIdentifier>
    {
        new(EnrollmentIdentitySid),
        new("S-1-1-0"),
        new("S-1-5-11"),
    };

    /// <summary>Puts a custom Application Policy in the OID container, as the Certificate Templates console's "New Application Policy" does.</summary>
    public void AddApplicationPolicy(string oid, string displayName)
    {
        lock (_enrollmentServices)
        {
            _enterpriseOids.Add(new EnterpriseOidEntry(oid, displayName, Flags: 3));
        }
    }

    /// <summary>Puts one Certification Authority and its Certificate Templates in the directory.</summary>
    public void AddCertificationAuthority(string name, params CertificateTemplateSpec[] certificateTemplates)
    {
        lock (_enrollmentServices)
        {
            _enrollmentServices.Add(new EnrollmentServiceEntry(
                name,
                [.. certificateTemplates.Select(t => t.Name)],
                CertificationAuthoritySecurityDescriptor(enrollPermitted: true)));
        }

        foreach (CertificateTemplateSpec template in certificateTemplates)
        {
            Replace(template);
        }
    }

    /// <summary>
    /// Removes or restores the Certification Authority's own Enroll permission ("Request
    /// Certificates"), the way an administrator puts a CA into maintenance mode and takes it out
    /// again; the CA writes the change to its directory object at once.
    /// </summary>
    public void SetEnrollPermitted(string certificationAuthority, bool permitted)
    {
        lock (_enrollmentServices)
        {
            int index = _enrollmentServices.FindIndex(entry => entry.CommonName == certificationAuthority);
            _enrollmentServices[index] = _enrollmentServices[index] with
            {
                SecurityDescriptor = CertificationAuthoritySecurityDescriptor(permitted),
            };
        }
    }

    /// <summary>Puts certificates in the <c>cACertificate</c> attribute of the Certification Authority's object, as its installation does.</summary>
    public void SetCertificationAuthorityCertificates(string certificationAuthority, params byte[][] certificates)
    {
        lock (_enrollmentServices)
        {
            int index = _enrollmentServices.FindIndex(entry => entry.CommonName == certificationAuthority);
            _enrollmentServices[index] = _enrollmentServices[index] with { Certificates = certificates };
        }
    }

    /// <summary>Leaves the Certification Authority's object without a readable security descriptor, which the ACME Server must not read as a grant.</summary>
    public void RemoveCertificationAuthoritySecurityDescriptor(string certificationAuthority)
    {
        lock (_enrollmentServices)
        {
            int index = _enrollmentServices.FindIndex(entry => entry.CommonName == certificationAuthority);
            _enrollmentServices[index] = _enrollmentServices[index] with { SecurityDescriptor = null };
        }
    }

    /// <summary>Publishes one more Certificate Template on a Certification Authority already in the directory.</summary>
    public void Publish(string certificationAuthority, CertificateTemplateSpec certificateTemplate)
    {
        lock (_enrollmentServices)
        {
            int index = _enrollmentServices.FindIndex(entry => entry.CommonName == certificationAuthority);
            EnrollmentServiceEntry entry = _enrollmentServices[index];
            _enrollmentServices[index] = entry with
            {
                CertificateTemplates = [.. entry.CertificateTemplates, certificateTemplate.Name],
            };
        }

        Replace(certificateTemplate);
    }

    /// <summary>Withdraws a Certificate Template from a Certification Authority, the way unpublishing it in the console does; the template object stays.</summary>
    public void Unpublish(string certificationAuthority, string certificateTemplate)
    {
        lock (_enrollmentServices)
        {
            int index = _enrollmentServices.FindIndex(entry => entry.CommonName == certificationAuthority);
            EnrollmentServiceEntry entry = _enrollmentServices[index];
            _enrollmentServices[index] = entry with
            {
                CertificateTemplates = [.. entry.CertificateTemplates.Where(name => !string.Equals(name, certificateTemplate, StringComparison.OrdinalIgnoreCase))],
            };
        }
    }

    /// <summary>Deletes a Certificate Template from the directory; the Certification Authorities publishing it keep naming it, as they do in Active Directory.</summary>
    public void Delete(string certificateTemplate)
    {
        lock (_enrollmentServices)
        {
            _certificateTemplates.RemoveAll(existing =>
                string.Equals(existing.CommonName, certificateTemplate, StringComparison.OrdinalIgnoreCase));
        }
    }

    /// <summary>Changes a Certificate Template already in the directory, the way an administrator would in the console.</summary>
    public void Replace(CertificateTemplateSpec certificateTemplate)
    {
        lock (_enrollmentServices)
        {
            _certificateTemplates.RemoveAll(existing =>
                string.Equals(existing.CommonName, certificateTemplate.Name, StringComparison.OrdinalIgnoreCase));
            _certificateTemplates.Add(new CertificateTemplateEntry(
                certificateTemplate.Name,
                certificateTemplate.Oid,
                certificateTemplate.DisplayName,
                certificateTemplate.Flags,
                certificateTemplate.IsOfflineTemplate ? EnrolleeSuppliesSubject : 0,
                certificateTemplate.RequiresManagerApproval ? PendAllRequests : 0,
                certificateTemplate.MajorRevision,
                certificateTemplate.OverlapPeriod is { } overlap ? PkiPeriodBytes(overlap) : null,
                SecurityDescriptorFor(certificateTemplate),
                certificateTemplate.SchemaVersion,
                certificateTemplate.RequestAgentSignatureCount,
                certificateTemplate.PrivateKeyFlags,
                certificateTemplate.RequestAgentApplicationPolicies ?? ApplicationPoliciesFor(certificateTemplate),
                certificateTemplate.RequestAgentIssuancePolicies,
                certificateTemplate.ExtendedKeyUsages,
                certificateTemplate.MinimumKeySize,
                certificateTemplate.SupersededTemplates,
                certificateTemplate.ExpirationPeriod is { } expiration ? PkiPeriodBytes(expiration) : null));
        }
    }

    /// <summary>
    /// Runs while a read is in flight, before the directory answers: a task that does not complete
    /// is a domain controller that accepted the connection and never answers the bind.
    /// </summary>
    public Func<Task>? WhileReading { get; set; }

    private int _reads;

    /// <summary>How many reads were made.</summary>
    public int Reads => Volatile.Read(ref _reads);

    public Task<ActiveDirectorySnapshot> ReadAsync(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _reads);

        return WhileReading is null ? Answer() : AfterAsync(WhileReading());
    }

    private async Task<ActiveDirectorySnapshot> AfterAsync(Task first)
    {
        await first;

        return await Answer();
    }

    private Task<ActiveDirectorySnapshot> Answer()
    {
        if (Failure is not null)
        {
            return Task.FromException<ActiveDirectorySnapshot>(Failure);
        }

        lock (_enrollmentServices)
        {
            return Task.FromResult(new ActiveDirectorySnapshot(
                [.. _enrollmentServices],
                [.. _certificateTemplates],
                EnrollmentIdentityUnresolved is null
                    ? new DirectoryPrincipal(EnrollmentIdentityAccount, new SecurityIdentifier(EnrollmentIdentitySid), [])
                    : null,
                EnrollmentIdentityUnresolved,
                [.. _enterpriseOids]));
        }
    }

    /// <summary>
    /// The <c>msPKI-RA-Application-Policies</c> the console writes: on a key storage provider
    /// template the property set naming the key algorithm, as a lab export shows it; on a legacy
    /// provider or older template nothing, since those state no algorithm there.
    /// </summary>
    private static IReadOnlyList<string> ApplicationPoliciesFor(CertificateTemplateSpec template)
    {
        bool propertySet = template.SchemaVersion >= 3 && (template.PrivateKeyFlags & UseLegacyProvider) is 0;

        if (!propertySet || template.KeyAlgorithm is null)
        {
            return [];
        }

        return
        [
            $"msPKI-Asymmetric-Algorithm`PZPWSTR`{template.KeyAlgorithm}`msPKI-Hash-Algorithm`PZPWSTR`SHA1`msPKI-Key-Usage`DWORD`16777215`" +
            "msPKI-Symmetric-Algorithm`PZPWSTR`3DES`msPKI-Symmetric-Key-Length`DWORD`168`",
        ];
    }

    /// <summary>The PKI_PERIOD encoding: eight little-endian bytes of the duration in 100-nanosecond intervals, negated.</summary>
    private static byte[] PkiPeriodBytes(TimeSpan period)
    {
        byte[] value = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(value, -period.Ticks);

        return value;
    }

    private static byte[] SecurityDescriptorFor(CertificateTemplateSpec template) => Descriptor(template.EnrollPermitted);

    /// <summary>The CA's object as the CA writes it: Enroll for Authenticated Users, the default, or nobody at all.</summary>
    private static byte[] CertificationAuthoritySecurityDescriptor(bool enrollPermitted) => Descriptor(enrollPermitted, "S-1-5-11");

    private static byte[] Descriptor(bool enrollPermitted, string sid = EnrollmentIdentitySid)
    {
        string dacl = enrollPermitted ? $"D:(OA;;CR;{EnrollRight};;{sid})" : "D:";
        RawSecurityDescriptor descriptor = new("O:BAG:BA" + dacl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);

        return bytes;
    }
}
