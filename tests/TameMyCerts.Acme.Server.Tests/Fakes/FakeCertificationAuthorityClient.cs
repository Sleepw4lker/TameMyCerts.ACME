using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for ADCS, which the test suite never reaches. Issues for real: a two-tier PKI of its
/// own signs whatever CSR arrives, honouring its subject alternative names, so that the
/// verification the ACME Server performs before delivery has something genuine to verify. A test
/// about a Certification Authority that misbehaves says how it misbehaves.
/// </summary>
public sealed class FakeCertificationAuthorityClient : ICertificationAuthorityClient, IDisposable
{
    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _policyKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly List<ECDsa> _retiredIssuingKeys = [];
    private ECDsa _issuingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private byte _nextAuthoritySerialNumber = 0x03;
    private int _administrationVerifications;
    private readonly List<CertificateSubmission> _submissions = [];
    private readonly List<X509Certificate2> _issued = [];
    private readonly List<(string ConfigurationString, string SerialNumber, RevocationReason Reason)> _revoked = [];
    private readonly Dictionary<(string ConfigurationString, int RequestId), X509Certificate2> _issuedByRequest = [];
    private readonly List<(string ConfigurationString, int RequestId)> _retrievals = [];
    private readonly List<X509Certificate2> _retiredAuthorityCertificates = [];
    private readonly List<int> _requestIdsHandedOut = [];
    private int _nextRequestId = 4711;

    public FakeCertificationAuthorityClient()
    {
        DateTimeOffset notBefore = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        CertificateRequest root = new(
            new X500DistinguishedName("CN=CONTOSO-ROOT-CA"),
            _rootKey,
            HashAlgorithmName.SHA256);
        root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        root.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(root.PublicKey, false));
        RootCertificate = root.CreateSelfSigned(notBefore, notBefore.AddYears(20));
        IssuingCertificate = CreateIssuingCertificate(serialNumber: [0x01, 0x02]);
    }

    public IDictionary<string, string> ConfigurationStrings { get; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public X509Certificate2 RootCertificate { get; }

    /// <summary>The issuing CA's certificate as it stands now: what a chain built at retrieval time carries.</summary>
    public X509Certificate2 IssuingCertificate { get; private set; }

    /// <summary>
    /// The certificate of a CA between the root and the issuing CA, as it stands now, once a test
    /// has made the PKI three-tier with <see cref="AddPolicyCertificationAuthority"/>; null in the
    /// two-tier PKI every other test runs against.
    /// </summary>
    public X509Certificate2? PolicyCertificate { get; private set; }

    /// <summary>
    /// Issues from the root directly, the way a single-tier PKI does: the root signs each
    /// certificate and is named as its issuer, and the chain handed back is the certificate and the root.
    /// </summary>
    public bool IssuesFromRoot { get; set; }

    /// <summary>Every retrieval that reached the CA, by the coordinates it was asked with.</summary>
    public IReadOnlyList<(string ConfigurationString, int RequestId)> Retrievals => _retrievals;

    /// <summary>Request rows an administrator has since removed from the CA database.</summary>
    public HashSet<int> DeletedRequests { get; } = [];

    /// <summary>Set to make every retrieval fail the way an unreachable CA would.</summary>
    public Exception? RetrieveFailure { get; set; }

    /// <summary>Hands back a certificate that is not the one issued under the request: a CA database not left alone.</summary>
    public bool RetrievesAnotherCertificate { get; set; }

    /// <summary>Every submission that reached the CA, as it arrived.</summary>
    public IReadOnlyList<CertificateSubmission> Submissions => _submissions;

    /// <summary>Every certificate the CA issued, whether or not the ACME Server delivered it.</summary>
    public IReadOnlyList<X509Certificate2> Issued => _issued;

    /// <summary>Every request identifier the CA has handed out: the CA database's row key, which no client is ever told.</summary>
    public IReadOnlyList<int> RequestIdsHandedOut => _requestIdsHandedOut;

    /// <summary>
    /// What this fake knows that must never reach a client in a problem document (ADR 0086): every
    /// configuration string it addresses a Certification Authority by, and the text of every
    /// exception it has been told to throw. The Certification Authority's name and the denial
    /// message of a refused submission are not among them: the first is on the client's own
    /// certificate, the second is relayed on purpose.
    /// </summary>
    public IReadOnlyList<string> TextsNotToDisclose =>
    [
        .. ConfigurationStrings.Values,
        .. new[]
            {
                RetrieveFailure, SubmitFailure, RevokeFailure, ProbeFailure, AdministrationUnavailable, AdministrationProbeFailure,
            }
            .Concat(SubmitFailures.Values)
            .Concat(ProbeFailures.Values)
            .Concat(AdministrationProbeFailures.Values)
            .OfType<Exception>()
            .Select(exception => exception.Message),
    ];

    public IReadOnlyList<(string ConfigurationString, string SerialNumber, RevocationReason Reason)> Revocations => _revoked;

    /// <summary>Set to have the next submission answered with this instead of a certificate.</summary>
    public CertificateSubmissionResult? NextResult { get; set; }

    /// <summary>
    /// Runs while a submission is in flight, before the CA answers: what a test does to observe
    /// or disturb the ACME Server between writing its intent and recording the outcome.
    /// </summary>
    public Func<CertificateSubmission, Task>? WhileSubmitting { get; set; }

    /// <summary>Set to make every submission fail the way an unreachable CA would.</summary>
    public Exception? SubmitFailure { get; set; }

    /// <summary>What submitting to one Certification Authority throws, by configuration string: one of several being unreachable.</summary>
    public Dictionary<string, Exception> SubmitFailures { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>What probing one Certification Authority throws, by configuration string.</summary>
    public Dictionary<string, Exception> ProbeFailures { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Exception? RevokeFailure { get; set; }

    /// <summary>
    /// Run once, by the next revocation, after the Certification Authority has revoked and before
    /// the call returns: how a test lands something between the revocation and what the ACME
    /// Server records of it, such as a second request for the same certificate.
    /// </summary>
    public Func<Task>? AfterNextRevocation { get; set; }

    /// <summary>
    /// The Certificate Templates a probe of one Certification Authority says it has loaded, by
    /// configuration string, named as a test names them. The probe answers with the OID the harness
    /// gives each name, as a Certification Authority pairs each name with its OID. One not named
    /// here answers that its list could not be read, which takes nothing from what the directory
    /// lists.
    /// </summary>
    public Dictionary<string, string[]> LoadedTemplates { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Set to make every probe fail the way an unreachable CA would.</summary>
    public Exception? ProbeFailure { get; set; }

    /// <summary>Set to stand in for a host without the AD CS administration library.</summary>
    public Exception? AdministrationUnavailable { get; set; }

    /// <summary>Awaited by each attempt to load the AD CS administration library before it answers: how a test holds a check in flight.</summary>
    public Func<Task>? WhileVerifyingAdministration { get; set; }

    /// <summary>How often the ACME Server tried to load the AD CS administration library.</summary>
    public int AdministrationVerifications => Volatile.Read(ref _administrationVerifications);

    /// <summary>Set to make every administration probe fail the way a blocked TCP 445 would.</summary>
    public Exception? AdministrationProbeFailure { get; set; }

    /// <summary>What the administration probe of one Certification Authority throws, by configuration string.</summary>
    public Dictionary<string, Exception> AdministrationProbeFailures { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Every configuration string the administration interface was probed for, in order.</summary>
    public List<string> AdministrationProbes { get; } = [];

    /// <summary>Every configuration string probed, in order.</summary>
    public List<string> Probes { get; } = [];

    /// <summary>Runs while a Connect-Only Probe is in flight, given the configuration string probed, before the CA answers.</summary>
    public Func<string, Task>? WhileProbing { get; set; }

    /// <summary>
    /// Runs while an Administration Probe is in flight, given the configuration string probed,
    /// before the CA answers: a task that does not complete is an administration interface that
    /// accepted the call and never answers.
    /// </summary>
    public Func<string, Task>? WhileProbingAdministration { get; set; }

    /// <summary>Runs while the configuration strings are being enumerated, before the enumeration ends.</summary>
    public Func<Task>? WhileRefreshing { get; set; }

    /// <summary>Issues with no subject alternative names at all, the way a CA does when it silently drops the request attribute.</summary>
    public bool OmitSubjectAlternativeNames { get; set; }

    /// <summary>Issues for a key that is not the one in the CSR.</summary>
    public bool IssueForAnotherKey { get; set; }

    /// <summary>
    /// Issues serial numbers with the high bit set, which DER encodes with a leading zero octet:
    /// the case where "the serial number" has two spellings and only one of them is right.
    /// </summary>
    public bool SerialNumbersWithHighBit { get; set; }

    /// <summary>
    /// Issues under this subject instead of the CSR's: a CA whose policy module, or whose template set to
    /// build the subject from the directory, wrote one of its own.
    /// </summary>
    public X500DistinguishedName? Subject { get; set; }

    /// <summary>The requested names plus this one: a CA that added a name of its own.</summary>
    public string? AdditionalDnsName { get; set; }

    /// <summary>The requested names plus an e-mail address: a name of a kind nobody proved control of.</summary>
    public string? AdditionalEmailAddress { get; set; }

    /// <summary>Issues serial numbers this many octets long instead of sixteen: a CA configured past what RFC 5280 allows.</summary>
    public int? SerialNumberOctets { get; set; }

    /// <summary>Issues with this basic constraints extension: a CA that made a CA certificate of an end-entity request.</summary>
    public X509BasicConstraintsExtension? BasicConstraints { get; set; }

    /// <summary>Issues with this extension as well: a CA that copied one from the request, or wrote one of its own.</summary>
    public X509Extension? AdditionalExtension { get; set; }

    /// <summary>Names the issuer by a key identifier this many octets long instead of its own: a CA that writes an unusual one.</summary>
    public int? AuthorityKeyIdentifierOctets { get; set; }

    /// <summary>
    /// Issues for this long instead of a year: a CA whose own certificate expires sooner than the
    /// template's validity, or whose validity period setting caps it, truncating every certificate.
    /// </summary>
    public TimeSpan? Lifetime { get; set; }

    /// <summary>
    /// Issues a certificate the way an administrator enrolling at the CA directly does: the same
    /// issuer, and nothing about it in the ACME Server's own records.
    /// </summary>
    public X509Certificate2 IssueBesideAcme(byte[] certificateSigningRequest)
    {
        X509Certificate2 certificate = Issue(certificateSigningRequest);
        _issued.Add(certificate);

        return certificate;
    }

    /// <summary>
    /// Renews the issuing CA's certificate, by default with the same key, the way an administrator
    /// renewing the CA without a new key pair does: the certificates it issued still name it by key
    /// identifier, and a chain built from now on carries the renewed certificate. With a new key,
    /// the certificates it issues from now on name the new key, and the earlier ones only the old.
    /// </summary>
    public X509Certificate2 RenewIssuingCertificate(bool newKey = false)
    {
        if (newKey)
        {
            _retiredIssuingKeys.Add(_issuingKey);
            _issuingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        }

        _retiredAuthorityCertificates.Add(IssuingCertificate);
        IssuingCertificate = CreateIssuingCertificate(serialNumber: [0x01, _nextAuthoritySerialNumber++]);

        return IssuingCertificate;
    }

    /// <summary>
    /// Puts a CA between the root and the issuing CA, before anything is issued: a three-tier PKI.
    /// The issuing CA's certificate is issued anew by it.
    /// </summary>
    public void AddPolicyCertificationAuthority()
    {
        PolicyCertificate = CreatePolicyCertificate(serialNumber: [0x02, 0x01]);
        _retiredAuthorityCertificates.Add(IssuingCertificate);
        IssuingCertificate = CreateIssuingCertificate(serialNumber: [0x01, _nextAuthoritySerialNumber++]);
    }

    /// <summary>
    /// Renews the certificate of the CA above the issuing CA with the same key: the issuing CA's
    /// certificate stays as it is, and names both by key identifier, and a chain built from now on
    /// carries the renewed one.
    /// </summary>
    public X509Certificate2 RenewPolicyCertificate()
    {
        _retiredAuthorityCertificates.Add(PolicyCertificate!);
        PolicyCertificate = CreatePolicyCertificate(serialNumber: [0x02, _nextAuthoritySerialNumber++]);

        return PolicyCertificate;
    }

    /// <summary>How many times the probe round asked for the configuration strings to be enumerated afresh.</summary>
    public int Refreshes { get; private set; }

    /// <summary>Set to have the refresh fail, the way an unreachable directory would.</summary>
    public Exception? RefreshFailure { get; set; }

    /// <summary>The names AD CS is pretended to enumerate more than one Certification Authority under.</summary>
    public IReadOnlyList<CertificationAuthorityNameCollision> NameCollisions { get; set; } = [];

    public Task RefreshConfigurationStringsAsync(CancellationToken cancellationToken)
    {
        Refreshes++;

        Task answer = RefreshFailure is null ? Task.CompletedTask : Task.FromException(RefreshFailure);

        return WhileRefreshing is null ? answer : AfterAsync(WhileRefreshing(), answer);
    }

    public Task<string> GetConfigurationStringAsync(
        string certificationAuthorityName,
        CancellationToken cancellationToken) =>
        Task.FromResult(ConfigurationStrings[certificationAuthorityName]);

    public Task<IReadOnlyList<string>> FindConfigurationStringsAsync(
        string certificationAuthorityName,
        CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<string>>(
            ConfigurationStrings.TryGetValue(certificationAuthorityName, out string? found) ? [found] : []);

    /// <summary>
    /// Moves a Certification Authority to another host the way an AD CS migration does: same name,
    /// same key, its database restored there, so every request it held is held at the new address
    /// and none at the old one any more.
    /// </summary>
    public void MoveCertificationAuthority(string certificationAuthorityName, string newConfigurationString)
    {
        string oldConfigurationString = ConfigurationStrings[certificationAuthorityName];
        ConfigurationStrings[certificationAuthorityName] = newConfigurationString;

        foreach (KeyValuePair<(string ConfigurationString, int RequestId), X509Certificate2> held in _issuedByRequest.ToList())
        {
            if (held.Key.ConfigurationString == oldConfigurationString)
            {
                _issuedByRequest.Remove(held.Key);
                _issuedByRequest[(newConfigurationString, held.Key.RequestId)] = held.Value;
            }
        }
    }

    public async Task<CertificateSubmissionResult> SubmitAsync(CertificateSubmission submission, CancellationToken cancellationToken)
    {
        if (SubmitFailure is not null)
        {
            throw SubmitFailure;
        }

        if (SubmitFailures.TryGetValue(submission.ConfigurationString, out Exception? failure))
        {
            throw failure;
        }

        _submissions.Add(submission);

        if (WhileSubmitting is not null)
        {
            await WhileSubmitting(submission);
        }

        if (NextResult is not null)
        {
            CertificateSubmissionResult scripted = NextResult;
            NextResult = null;

            return scripted;
        }

        X509Certificate2 certificate = Issue(submission.CertificateSigningRequestDer);
        _issued.Add(certificate);
        int requestId = _nextRequestId++;
        _requestIdsHandedOut.Add(requestId);
        _issuedByRequest[(submission.ConfigurationString, requestId)] = certificate;

        // Root first and the certificate before its issuer: the order a client needs is not the
        // order ADCS hands back, and it is the ACME Server's job to sort it out.
        return CertificateSubmissionResult.Issued(requestId, certificate.RawData, ChainOf(certificate));
    }

    public Task<RetrievedCertificate?> RetrieveCertificateAsync(string configurationString, int requestId, CancellationToken cancellationToken)
    {
        if (RetrieveFailure is not null)
        {
            return Task.FromException<RetrievedCertificate?>(RetrieveFailure);
        }

        _retrievals.Add((configurationString, requestId));

        if (DeletedRequests.Contains(requestId)
            || !_issuedByRequest.TryGetValue((configurationString, requestId), out X509Certificate2? certificate))
        {
            return Task.FromResult<RetrievedCertificate?>(null);
        }

        X509Certificate2 held = RetrievesAnotherCertificate ? IssuingCertificate : certificate;

        return Task.FromResult<RetrievedCertificate?>(new RetrievedCertificate(held.RawData, ChainOf(held)));
    }

    public Task<CertificationAuthorityProbe> ProbeAsync(string configurationString, CancellationToken cancellationToken)
    {
        if (ProbeFailure is not null)
        {
            return Task.FromException<CertificationAuthorityProbe>(ProbeFailure);
        }

        if (ProbeFailures.TryGetValue(configurationString, out Exception? failure))
        {
            return Task.FromException<CertificationAuthorityProbe>(failure);
        }

        lock (Probes)
        {
            Probes.Add(configurationString);
        }

        Task<CertificationAuthorityProbe> answer = Task.FromResult(LoadedTemplates.TryGetValue(configurationString, out string[]? loaded)
            ? new CertificationAuthorityProbe(new HashSet<string>(loaded.Select(TestOids.For), StringComparer.Ordinal), TemplatesUnreadable: null)
            : new CertificationAuthorityProbe(LoadedTemplates: null, "The fake was told nothing about this Certification Authority's templates."));

        return WhileProbing is null ? answer : AfterAsync(WhileProbing(configurationString), answer);
    }

    private static async Task<T> AfterAsync<T>(Task first, Task<T> then)
    {
        await first;

        return await then;
    }

    private static async Task AfterAsync(Task first, Task then)
    {
        await first;
        await then;
    }

    public Task ProbeAdministrationAsync(string configurationString, CancellationToken cancellationToken)
    {
        lock (AdministrationProbes)
        {
            AdministrationProbes.Add(configurationString);
        }

        Task answer = AdministrationProbeFailure is not null
            ? Task.FromException(AdministrationProbeFailure)
            : AdministrationProbeFailures.TryGetValue(configurationString, out Exception? failure)
                ? Task.FromException(failure)
                : Task.CompletedTask;

        return WhileProbingAdministration is null ? answer : AfterAsync(WhileProbingAdministration(configurationString), answer);
    }

    public async Task VerifyAdministrationAvailableAsync(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _administrationVerifications);

        if (WhileVerifyingAdministration is not null)
        {
            await WhileVerifyingAdministration();
        }

        if (AdministrationUnavailable is not null)
        {
            throw AdministrationUnavailable;
        }
    }

    public Task RevokeCertificateAsync(
        string configurationString,
        string serialNumber,
        RevocationReason reason,
        CancellationToken cancellationToken)
    {
        if (RevokeFailure is not null)
        {
            return Task.FromException(RevokeFailure);
        }

        _revoked.Add((configurationString, serialNumber, reason));

        if (AfterNextRevocation is { } after)
        {
            AfterNextRevocation = null;

            return after();
        }

        return Task.CompletedTask;
    }

    public void Dispose()
    {
        RootCertificate.Dispose();
        IssuingCertificate.Dispose();
        PolicyCertificate?.Dispose();
        _rootKey.Dispose();
        _policyKey.Dispose();
        _issuingKey.Dispose();

        foreach (ECDsa key in _retiredIssuingKeys)
        {
            key.Dispose();
        }

        foreach (X509Certificate2 certificate in _issued.Concat(_retiredAuthorityCertificates))
        {
            certificate.Dispose();
        }
    }

    /// <summary>
    /// The chain as ADCS hands it back: unordered, root included, built from the CA certificates
    /// as they stand now.
    /// </summary>
    private byte[][] ChainOf(X509Certificate2 certificate) => IssuesFromRoot
        ? [RootCertificate.RawData, certificate.RawData]
        : PolicyCertificate is null
            ? [RootCertificate.RawData, certificate.RawData, IssuingCertificate.RawData]
            : [RootCertificate.RawData, certificate.RawData, IssuingCertificate.RawData, PolicyCertificate.RawData];

    private X509Certificate2 CreatePolicyCertificate(byte[] serialNumber)
    {
        DateTimeOffset notBefore = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        CertificateRequest policy = new(
            new X500DistinguishedName("CN=CONTOSO-POLICY-CA"),
            _policyKey,
            HashAlgorithmName.SHA256);
        policy.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        policy.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(policy.PublicKey, false));
        policy.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(RootCertificate, true, false));

        return policy
            .Create(RootCertificate, notBefore, notBefore.AddYears(15), serialNumber)
            .CopyWithPrivateKey(_policyKey);
    }

    private X509Certificate2 CreateIssuingCertificate(byte[] serialNumber)
    {
        DateTimeOffset notBefore = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        CertificateRequest issuing = new(
            new X500DistinguishedName("CN=CONTOSO-ISSUING-CA"),
            _issuingKey,
            HashAlgorithmName.SHA256);
        issuing.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuing.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(issuing.PublicKey, false));
        X509Certificate2 issuer = PolicyCertificate ?? RootCertificate;
        issuing.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));

        return issuing
            .Create(issuer, notBefore, notBefore.AddYears(10), serialNumber)
            .CopyWithPrivateKey(_issuingKey);
    }

    private X509Certificate2 Issue(byte[] certificateSigningRequest)
    {
        var requested = CertificateRequest.LoadSigningRequest(
            certificateSigningRequest,
            HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

        X509Certificate2 issuer = IssuesFromRoot ? RootCertificate : IssuingCertificate;
        using ECDsa? anotherKey = IssueForAnotherKey ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
        X500DistinguishedName subject = Subject ?? requested.SubjectName;
        CertificateRequest issued = anotherKey is null
            ? new CertificateRequest(subject, requested.PublicKey, HashAlgorithmName.SHA256)
            : new CertificateRequest(subject, anotherKey, HashAlgorithmName.SHA256);

        X509SubjectAlternativeNameExtension? names = requested.CertificateExtensions
            .OfType<X509SubjectAlternativeNameExtension>()
            .SingleOrDefault();

        if (!OmitSubjectAlternativeNames && (names is not null || AdditionalDnsName is not null || AdditionalEmailAddress is not null))
        {
            SubjectAlternativeNameBuilder builder = new();

            foreach (string dnsName in names?.EnumerateDnsNames() ?? [])
            {
                builder.AddDnsName(dnsName);
            }

            foreach (System.Net.IPAddress address in names?.EnumerateIPAddresses() ?? [])
            {
                builder.AddIpAddress(address);
            }

            if (AdditionalDnsName is not null)
            {
                builder.AddDnsName(AdditionalDnsName);
            }

            if (AdditionalEmailAddress is not null)
            {
                builder.AddEmailAddress(AdditionalEmailAddress);
            }

            issued.CertificateExtensions.Add(builder.Build());
        }

        if (BasicConstraints is not null)
        {
            issued.CertificateExtensions.Add(BasicConstraints);
        }

        if (AdditionalExtension is not null)
        {
            issued.CertificateExtensions.Add(AdditionalExtension);
        }

        issued.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(issued.PublicKey, false));
        issued.CertificateExtensions.Add(AuthorityKeyIdentifierOctets is int keyIdentifierOctets
            ? X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(RandomNumberGenerator.GetBytes(keyIdentifierOctets))
            : X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));

        byte[] serialNumber = RandomNumberGenerator.GetBytes(SerialNumberOctets ?? 16);

        if (SerialNumbersWithHighBit)
        {
            serialNumber[0] |= 0x80;
        }
        else
        {
            // Never a zero first octet either, which DER would drop and leave the serial shorter.
            serialNumber[0] = (byte)((serialNumber[0] & 0x7F) | 0x01);
        }
        DateTimeOffset notBefore = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

        // The signature generator overload, because the request's key may be RSA while the
        // issuing CA signs with ECDSA; the certificate-issuer overload insists they match.
        return issued.Create(
            issuer.SubjectName,
            X509SignatureGenerator.CreateForECDsa(IssuesFromRoot ? _rootKey : _issuingKey),
            notBefore,
            Lifetime is TimeSpan lifetime ? notBefore + lifetime : notBefore.AddYears(1),
            serialNumber);
    }
}
