using System.Runtime.InteropServices;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.CertificationAuthority.Interop;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.CertificationAuthority;

/// <summary>
/// The port onto ADCS, over the COM seam: what the ACME Server makes of what ADCS says.
/// </summary>
/// <remarks>
/// Every operation opens an object bound to its Certification Authority, uses it once and releases
/// it. The COM calls are synchronous and block for a round trip to the CA, so they run on a pool
/// thread.
/// </remarks>
public sealed partial class CertificationAuthorityClient(
    ICertificationAuthorityInterop interop,
    ILogger<CertificationAuthorityClient> logger) : ICertificationAuthorityClient
{
    /// <summary>CR_IN_BASE64: the body is base64 encoded, which is lossless.</summary>
    private const int Base64Encoding = 0x1;

    /// <summary>
    /// CR_IN_PKCS10: the body is the client's request as it stands. The format is a value in
    /// CR_IN_FORMATMASK, never a bit to be combined with another: PKCS#10 and PKCS#7 are
    /// alternatives, and or-ing them together names neither.
    /// </summary>
    private const int Pkcs10Format = 0x100;

    /// <summary>CR_IN_PKCS7: the body is a PKCS#7 carrying the client's request, signed by a Request Agent Certificate.</summary>
    private const int Pkcs7Format = 0x300;

    /// <summary>CR_OUT_BASE64: the issued certificate alone.</summary>
    private const int CertificateFlags = 0x1;

    /// <summary>CR_OUT_BASE64 | CR_OUT_CHAIN: the PKCS#7 the CA built, certificate and issuers up to the root.</summary>
    private const int ChainFlags = 0x1 | 0x100;

    /// <summary>CR_PROP_CANAME as a PROPTYPE_STRING: the lightest keyed read of a CA there is.</summary>
    private const int NameProperty = 6;

    /// <summary>
    /// CR_PROP_TEMPLATES as a PROPTYPE_STRING: the Certificate Templates the CA has loaded, as
    /// name and OID on alternate lines (MS-WCCE). What the CA itself will accept, which can lag
    /// behind what the directory lists for it (ADR 0061).
    /// </summary>
    private const int TemplatesProperty = 0x1D;

    private const int StringPropertyType = 4;

    /// <summary>A zero date on revocation tells the CA to use its own clock.</summary>
    private static readonly DateTime s_revokeNow = DateTime.FromOADate(0);

    /// <summary>REGDB_E_CLASSNOTREG: the COM class is not on this machine.</summary>
    private const int ClassNotRegistered = unchecked((int)0x80040154);

    /// <summary>E_ACCESSDENIED: the Certification Authority refused to let the Enrollment Identity perform the operation.</summary>
    private const int AccessDenied = unchecked((int)0x80070005);

    /// <summary>CERTSRV_E_ENROLL_DENIED: the Certification Authority does not grant the Enrollment Identity Enroll on itself.</summary>
    private const int EnrollDenied = unchecked((int)0x80094011);

    /// <summary>
    /// The HRESULTs of a call that never reached the Certification Authority: RPC_S_SERVER_UNAVAILABLE,
    /// RPC_S_SERVER_TOO_BUSY (refused before the call was taken), WSAECONNREFUSED and
    /// WSAEHOSTUNREACH. A timeout or a call that failed midway is deliberately not among them: the
    /// Certification Authority may have received those (ADR 0061).
    /// </summary>
    private static readonly HashSet<int> s_transportFailures =
    [
        unchecked((int)0x800706BA),
        unchecked((int)0x800706BB),
        unchecked((int)0x8007274D),
        unchecked((int)0x80072751),
    ];

    /// <summary>
    /// The HRESULTs of a submission that never reached the Certification Authority, once it has
    /// answered the read of its name: those of <see cref="s_transportFailures"/> but
    /// RPC_S_SERVER_UNAVAILABLE, which the lab saw when the Certification Authority died with the
    /// call inside it (#1907). The others cannot end a call already inside it (ADR 0128).
    /// </summary>
    private static readonly HashSet<int> s_submissionTransportFailures =
    [
        unchecked((int)0x800706BB),
        unchecked((int)0x8007274D),
        unchecked((int)0x80072751),
    ];

    /// <summary>
    /// ERROR_FILE_NOT_FOUND: what the CA database answers for a row that is not there, which is
    /// also what a revocation by a misspelt serial number gets. Taken from certutil's behaviour,
    /// not measured against a live CA; the lab tier is where it gets proved.
    /// </summary>
    private const int RowNotFound = unchecked((int)0x80070002);

    /// <summary>What a request row must say for a certificate to be there to read: issued, or issued and since revoked.</summary>
    private static readonly HashSet<RequestDisposition> s_holdingACertificate =
        new HashSet<RequestDisposition> { RequestDisposition.Issued, RequestDisposition.Revoked };

    /// <summary>
    /// Sanitized name and sanitized short name to configuration strings, as the last enumeration
    /// found them, each distinct one once and in the order ADCS listed them. The mapping changes
    /// only when a Certification Authority is added, removed or moved, so every lookup reads it
    /// from here, and the probe round refreshes it. The map is replaced whole, never edited, so readers on other threads
    /// need no lock.
    /// </summary>
    private volatile Dictionary<string, List<string>> _configurationStrings =
        new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

    /// <summary>The names more than one Certification Authority went by at the last enumeration, so that each is warned of once.</summary>
    private readonly ChangeTracker<NameCollision> _collisions = new();

    // The same, as the port reports them; replaced whole at each enumeration.
    private volatile IReadOnlyList<CertificationAuthorityNameCollision> _nameCollisions = [];

    /// <inheritdoc/>
    public IReadOnlyList<CertificationAuthorityNameCollision> NameCollisions => _nameCollisions;

    /// <inheritdoc/>
    public Task RefreshConfigurationStringsAsync(CancellationToken cancellationToken) =>
        Task.Run(() => Enumerate(), cancellationToken);

    /// <inheritdoc/>
    public Task<string> GetConfigurationStringAsync(string certificationAuthorityName, CancellationToken cancellationToken) =>
        Task.Run(() => GetConfigurationString(certificationAuthorityName), cancellationToken);

    /// <inheritdoc/>
    public Task<IReadOnlyList<string>> FindConfigurationStringsAsync(string certificationAuthorityName, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<string>>(
            _configurationStrings.TryGetValue(certificationAuthorityName, out List<string>? found) ? [.. found] : []);

    /// <inheritdoc/>
    public Task<CertificateSubmissionResult> SubmitAsync(CertificateSubmission submission, CancellationToken cancellationToken) =>
        Task.Run(() => Submit(submission), cancellationToken);

    /// <inheritdoc/>
    public Task<RetrievedCertificate?> RetrieveCertificateAsync(string configurationString, int requestId, CancellationToken cancellationToken) =>
        Task.Run(() => RetrieveCertificate(configurationString, requestId), cancellationToken);

    /// <inheritdoc/>
    public Task<CertificationAuthorityProbe> ProbeAsync(string configurationString, CancellationToken cancellationToken) =>
        Task.Run(() => Probe(configurationString), cancellationToken);

    /// <summary>
    /// The serial number goes to the CA in lowercase hex, which is how the CA database holds it
    /// and the only spelling its case-sensitive lookup finds; the platform prints it uppercase.
    /// </summary>
    public Task RevokeCertificateAsync(
        string configurationString,
        string serialNumber,
        RevocationReason reason,
        CancellationToken cancellationToken) =>
        WithAdministration(
            configurationString,
            administration => administration.RevokeCertificate(serialNumber.ToLowerInvariant(), (int)reason, s_revokeNow),
            OfficerRightMissing,
            cancellationToken);

    /// <summary>
    /// The Administration Probe: the same administration object revocation uses, asked for the
    /// Certification Authority's name (<c>CR_PROP_CANAME</c>, <c>ICertAdmin::GetCAProperty</c>).
    /// A property read changes nothing at the CA. ADCS answers it for an identity holding the
    /// officer right ("Issue and Manage Certificates"), which is the right revocation needs, and
    /// refuses it otherwise, so the probe proves exactly what revocation depends on. The Read
    /// permission is neither needed nor asked for. Reaching the CA through this object is what
    /// proves the path revocation takes, which the Connect-Only Probe's DCOM does not. A refusal
    /// is <see cref="AdministrationDeniedException"/>, so that it reads as a missing right and not
    /// as a path that is blocked; any other failure is thrown as it came.
    /// </summary>
    public Task ProbeAdministrationAsync(string configurationString, CancellationToken cancellationToken) =>
        WithAdministration(
            configurationString,
            administration => administration.GetCertificationAuthorityProperty(NameProperty, 0, StringPropertyType),
            (certificationAuthority, exception) => new AdministrationDeniedException(
                $"Certification Authority '{certificationAuthority}' answered and refused this ACME Server's identity its " +
                "administration interface: the identity lacks 'Issue and Manage Certificates' there, so revocation will " +
                "fail. Grant that right on the Certification Authority's Security tab (not 'Manage CA').",
                exception),
            cancellationToken);

    /// <inheritdoc/>
    public Task VerifyAdministrationAvailableAsync(CancellationToken cancellationToken) =>
        Task.Run(VerifyAdministrationAvailable, cancellationToken);

    /// <summary>
    /// One operation on a fresh administration object bound to the Certification Authority,
    /// released afterwards. Access denied here means the Enrollment Identity lacks the officer
    /// right the operation needs, and the failure says so (ADR 0004): <paramref name="denied"/>
    /// makes the exception thrown in its place from the configuration string and the refusal.
    /// </summary>
    private Task WithAdministration(
        string configurationString,
        Action<ICertificateAdministrationInterop> operation,
        Func<string, Exception, Exception> denied,
        CancellationToken cancellationToken) =>
        Task.Run(
            () =>
            {
                using ICertificateAdministrationInterop administration = interop.OpenAdministration(configurationString);

                try
                {
                    operation(administration);
                }
                catch (Exception exception) when (Answered(exception, AccessDenied))
                {
                    throw denied(configurationString, exception);
                }
            },
            cancellationToken);

    /// <summary>A revocation the Certification Authority refused for want of the officer right.</summary>
    private static InvalidOperationException OfficerRightMissing(string configurationString, Exception exception) =>
        new(
            $"Certification Authority '{configurationString}' refused the Enrollment Identity access: it does " +
            "not hold the 'Issue and Manage Certificates' (Certificate Manager, officer) right there. Grant that " +
            "right on the Certification Authority's Security tab to the identity this ACME Server runs as, and " +
            "not 'Manage CA', which is neither needed nor wanted.",
            exception)
        {
            // The audit trail and the Order's revocation outcome read the HRESULT
            // the Certification Authority answered from this exception, not .NET's own.
            HResult = exception.HResult,
        };

    /// <summary>
    /// Whether the Certification Authority answered a COM call with <paramref name="hresult"/>.
    /// The runtime raises E_ACCESSDENIED as an <see cref="UnauthorizedAccessException"/> and every
    /// other failure as a <see cref="COMException"/>, so both are its answer; an exception of any
    /// other kind carrying the same code is not.
    /// </summary>
    private static bool Answered(Exception exception, int hresult) =>
        exception is COMException or UnauthorizedAccessException
        && exception.HResult == hresult;

    private string GetConfigurationString(string certificationAuthorityName)
    {
        // The first ADCS listed, as before the map kept them all: a submission is not addressed
        // by an Issuance Record, so there is no stored address to prefer (ADR 0022).
        if (_configurationStrings.TryGetValue(certificationAuthorityName, out List<string>? cached))
        {
            return cached[0];
        }

        // A miss is a Certification Authority discovered since the last probe round: one
        // enumeration, whose result replaces the map.
        Enumeration enumeration = Enumerate();

        if (_configurationStrings.TryGetValue(certificationAuthorityName, out List<string>? found))
        {
            return found[0];
        }

        NameCollision? collision = enumeration.Collisions.FirstOrDefault(collision =>
            string.Equals(collision.Name, certificationAuthorityName, StringComparison.OrdinalIgnoreCase));

        throw new InvalidOperationException(collision is null
            ? $"Certification Authority '{certificationAuthorityName}' is not among those ADCS enumerates for this forest " +
                $"({string.Join(", ", enumeration.Configurations.Select(configuration => configuration.SanitizedName))}). " +
                "Its enrollment service object exists in the directory, since discovery found it; check that this host " +
                "is a member of the same forest and can reach a domain controller."
            : $"Certification Authority '{certificationAuthorityName}' is ambiguous: ADCS enumerates Certification Authorities " +
                $"{collision.CertificationAuthorities} under that name, so it is not addressed by it, lest one be sent " +
                "another's requests.");
    }

    /// <summary>
    /// Walks what ICertConfig lists (a directory round trip) and replaces the map with it, so a
    /// Certification Authority that was removed or renamed drops out as well.
    /// </summary>
    /// <remarks>
    /// Each Certification Authority is entered under its sanitized short name and its sanitized
    /// name, which are one name unless the sanitized name is longer than a <c>cn</c> holds: its
    /// enrollment service object is named by one of them, and the lookup is by that <c>cn</c>. A
    /// name two Certification Authorities both go by, which ADCS should never produce, is entered
    /// for neither, and a Warning names them the first time it is seen.
    /// </remarks>
    private Enumeration Enumerate()
    {
        IReadOnlyList<CertificationAuthorityConfiguration> configurations = interop.ReadConfigurations();
        Dictionary<string, List<string>> map = new(StringComparer.OrdinalIgnoreCase);

        // The Certification Authorities, by sanitized name, that go by each name of the map.
        Dictionary<string, List<string>> holders = new(StringComparer.OrdinalIgnoreCase);

        foreach (CertificationAuthorityConfiguration configuration in configurations)
        {
            foreach (string name in new[] { configuration.SanitizedShortName, configuration.SanitizedName }
                .Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!map.TryGetValue(name, out List<string>? strings))
                {
                    map[name] = [configuration.ConfigurationString];
                    holders[name] = [configuration.SanitizedName];

                    continue;
                }

                // A host name is not case-sensitive, so two spellings of one address are one address.
                if (!strings.Contains(configuration.ConfigurationString, StringComparer.OrdinalIgnoreCase))
                {
                    strings.Add(configuration.ConfigurationString);
                }

                if (!holders[name].Contains(configuration.SanitizedName, StringComparer.OrdinalIgnoreCase))
                {
                    holders[name].Add(configuration.SanitizedName);
                }
            }
        }

        NameCollision[] collisions =
        [
            .. holders
                .Where(holder => holder.Value.Count > 1)
                .Select(holder => new NameCollision(
                    holder.Key,
                    string.Join(", ", holder.Value.Select(certificationAuthority => $"\"{certificationAuthority}\"")))),
        ];

        _nameCollisions =
        [
            .. holders
                .Where(holder => holder.Value.Count > 1)
                .Select(holder => new CertificationAuthorityNameCollision(holder.Key, [.. holder.Value])),
        ];

        foreach (NameCollision collision in collisions)
        {
            map.Remove(collision.Name);
        }

        foreach (NameCollision collision in _collisions.Observe(collisions).Appeared)
        {
            LogNameCollision(logger, collision.Name, collision.CertificationAuthorities);
        }

        _configurationStrings = map;

        return new Enumeration(configurations, collisions);
    }

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "ADCS enumerates Certification Authorities {CertificationAuthorities} under the one name \"{Name}\", as a " +
            "sanitized name or a sanitized short name. No configuration string is looked up by that name, lest one of " +
            "them be sent another's requests.")]
    private static partial void LogNameCollision(ILogger logger, string name, string certificationAuthorities);

    /// <summary>What one enumeration listed, and the names it found more than one Certification Authority under.</summary>
    private sealed record Enumeration(
        IReadOnlyList<CertificationAuthorityConfiguration> Configurations,
        IReadOnlyList<NameCollision> Collisions);

    /// <summary>A name more than one Certification Authority goes by, and those Certification Authorities, quoted, in the order ADCS listed them.</summary>
    private sealed record NameCollision(string Name, string CertificationAuthorities);

    /// <summary>
    /// The body and the format flag for a submission: the client's request as it stands, or that
    /// request wrapped in the PKCS#7 a Request Agent Certificate signed before the submission
    /// (ADR 0042). The Certificate Template is named in the attribute string either way, which the
    /// Certification Authority reads whatever the format is.
    /// </summary>
    private static (byte[] Body, int Format) BodyOf(CertificateSubmission submission) =>
        submission.RequestAgentSignedRequest is byte[] signed
            ? (signed, Pkcs7Format)
            : (submission.CertificateSigningRequestDer, Pkcs10Format);

    private CertificateSubmissionResult Submit(CertificateSubmission submission)
    {
        (byte[] body, int format) = BodyOf(submission);

        using ICertificateRequestInterop request = interop.OpenRequest(submission.ConfigurationString);
        RequestDisposition disposition;

        try
        {
            // The Certification Authority's name first, as the Connect-Only Probe reads it: nothing
            // has been sent yet, so a transport failure here proves the request never arrived.
            // RPC_S_SERVER_UNAVAILABLE from Submit itself proves nothing, because a Certification
            // Authority that dies with the call inside it answers the same (ADR 0128).
            request.GetCertificationAuthorityProperty(NameProperty, 0, StringPropertyType);
        }
        catch (Exception exception) when (IsRefusal(exception))
        {
            throw Refused(submission.ConfigurationString, exception);
        }
        catch (Exception exception) when (IsTransportFailure(exception))
        {
            throw Unreachable(exception);
        }

        try
        {
            disposition = (RequestDisposition)request.Submit(
                Base64Encoding | format,
                Convert.ToBase64String(body),
                submission.RenderAttributes());
        }
        catch (Exception exception) when (IsRefusal(exception))
        {
            // An answer, not a transport failure: the Certification Authority was reached and will
            // take nothing from this identity (ADR 0061). The caller tries the next publisher.
            throw Refused(submission.ConfigurationString, exception);
        }
        catch (Exception exception) when (exception is COMException && s_submissionTransportFailures.Contains(exception.HResult))
        {
            // Refused before the call was taken: too busy, or the connection itself refused or
            // unroutable. Neither can happen to a call already inside the Certification Authority.
            throw Unreachable(exception);
        }

        // Submit has returned, so the Certification Authority has answered and the request row
        // exists. Whatever fails from here on, while the answer is read, is reported as a failure
        // carrying the request identifier and the disposition: thrown, it would read as a CA that
        // was never reached, which is marked unreachable and has the same request sent to the next
        // publisher (ADR 0061).
        int requestId = 0;

        try
        {
            requestId = request.GetRequestId();

            return Answer(request, disposition, requestId);
        }
        catch (Exception exception)
        {
            return CertificateSubmissionResult.Failed(
                requestId,
                $"Disposition {disposition}, but reading the answer failed: {exception.Message}",
                exception.HResult);
        }
    }

    /// <summary>The result for the disposition the Certification Authority answered a submission with.</summary>
    private static CertificateSubmissionResult Answer(ICertificateRequestInterop request, RequestDisposition disposition, int requestId)
    {
        switch (disposition)
        {
            case RequestDisposition.Issued:
                RetrievedCertificate issued = ReadCertificate(request);

                return CertificateSubmissionResult.Issued(requestId, issued.Certificate, issued.Chain);

            case RequestDisposition.Denied:
                return CertificateSubmissionResult.Denied(requestId, Verdict(request), request.GetLastStatus());

            case RequestDisposition.UnderSubmission:
                return CertificateSubmissionResult.Pending(requestId, Verdict(request), request.GetLastStatus());

            default:
                return CertificateSubmissionResult.Failed(
                    requestId,
                    $"Disposition {disposition}: {Verdict(request)}",
                    request.GetLastStatus());
        }
    }

    /// <summary>
    /// The Connect-Only Probe (ADR 0061). The read of the name is what establishes the connection,
    /// and is subject to the Enroll permission on the CA as a submission is, so a refusal there is
    /// classified exactly as a submission's. The read of the loaded templates comes second, over
    /// the connection the first made; a CA that answered the first and not the second was reached,
    /// so its failure is reported in the result rather than thrown.
    /// </summary>
    private CertificationAuthorityProbe Probe(string configurationString)
    {
        using ICertificateRequestInterop request = interop.OpenRequest(configurationString);

        try
        {
            request.GetCertificationAuthorityProperty(NameProperty, 0, StringPropertyType);
        }
        catch (Exception exception) when (IsRefusal(exception))
        {
            throw Refused(configurationString, exception);
        }

        try
        {
            object templates = request.GetCertificationAuthorityProperty(TemplatesProperty, 0, StringPropertyType);

            return new CertificationAuthorityProbe(TemplateOidsOf((string)templates), TemplatesUnreadable: null);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return new CertificationAuthorityProbe(LoadedTemplates: null, exception.Message);
        }
    }

    /// <summary>
    /// The OIDs out of CR_PROP_TEMPLATES: name and OID alternate, one per line, and a template
    /// without an OID has an empty line in its place, so lines are paired rather than filtered. The
    /// OID is what identifies a template (ADR 0063); the name beside it is not read.
    /// </summary>
    private static HashSet<string> TemplateOidsOf(string templates)
    {
        string[] lines = templates.Split('\n');
        HashSet<string> oids = new(StringComparer.Ordinal);

        for (int index = 1; index < lines.Length; index += 2)
        {
            string oid = lines[index].Trim('\0', '\r', ' ');

            if (oid.Length > 0)
            {
                oids.Add(oid);
            }
        }

        return oids;
    }

    /// <summary>
    /// Whether the Certification Authority Refused the Enrollment Identity: CERTSRV_E_ENROLL_DENIED,
    /// or access denied, whether the CA or its DCOM layer answered it. One classification for the
    /// probe and the submission, so that the two never disagree (ADR 0061).
    /// </summary>
    private static bool IsRefusal(Exception exception) =>
        Answered(exception, EnrollDenied) || Answered(exception, AccessDenied);

    /// <summary>
    /// Whether the call never reached the Certification Authority, so that making it again is
    /// safe (ADR 0061). The same classification for the read before a submission and a retrieval;
    /// the submission itself uses <see cref="s_submissionTransportFailures"/> (ADR 0128).
    /// </summary>
    private static bool IsTransportFailure(Exception exception) =>
        exception is COMException && s_transportFailures.Contains(exception.HResult);

    /// <summary>The transport's own words, which callers put beside the name of the Certification Authority.</summary>
    private static CertificationAuthorityUnreachableException Unreachable(Exception exception) =>
        new(exception.Message, exception.HResult, exception);

    private static EnrollmentRefusedException Refused(string configurationString, Exception exception) =>
        new(
            $"Certification Authority '{configurationString}' refused to let the Enrollment Identity request " +
            "certificates: it does not grant the Enroll permission (Request Certificates) on itself to the identity " +
            $"this ACME Server runs as, or has had it removed for maintenance. The Certification Authority said: {exception.Message}",
            exception.HResult,
            exception);

    /// <summary>
    /// One keyed read of the CA database (ADR 0019): the row under the request identifier, and
    /// the certificate and chain from it. The request identifier is the CA's primary key for the
    /// row, so the serial number slot the same call offers stays empty.
    /// </summary>
    private RetrievedCertificate? RetrieveCertificate(string configurationString, int requestId)
    {
        using ICertificateRequestInterop request = interop.OpenRequest(configurationString);
        RequestDisposition disposition;

        try
        {
            disposition = (RequestDisposition)request.GetIssuedCertificate(requestId, string.Empty);
        }
        catch (COMException exception) when (exception.HResult == RowNotFound)
        {
            return null;
        }
        catch (Exception exception) when (IsTransportFailure(exception))
        {
            throw Unreachable(exception);
        }

        return s_holdingACertificate.Contains(disposition) ? ReadCertificate(request) : null;
    }

    /// <summary>
    /// The certificate and the chain the CA built, from the response cached on the object by the
    /// last submission or lookup. ADCS returns the base64 wrapped at 64 columns with CRLF, which
    /// the decoder skips over.
    /// </summary>
    private static RetrievedCertificate ReadCertificate(ICertificateRequestInterop request) =>
        new(
            Convert.FromBase64String(request.GetCertificate(CertificateFlags)),
            ChainOf(Convert.FromBase64String(request.GetCertificate(ChainFlags))));

    /// <summary>
    /// The CA's own words and the status behind them, on any disposition that is not an issued
    /// certificate. Both are in the locale of the machine that produced them: the disposition
    /// message in the CA's, the status text in this one's. Either may be missing: a NULL BSTR or a
    /// failing HRESULT leaves the verdict without that text rather than without the disposition.
    /// </summary>
    private static string Verdict(ICertificateRequestInterop request)
    {
        int lastStatus = request.GetLastStatus();
        string dispositionMessage = TextOf(request.GetDispositionMessage);
        string statusText = TextOf(() => request.GetErrorMessageText(lastStatus));
        string status = statusText.Length is 0
            ? $"(last status 0x{lastStatus:X8})"
            : $"(last status 0x{lastStatus:X8}: {statusText})";

        return dispositionMessage.Length is 0 ? status : $"{dispositionMessage} {status}";
    }

    /// <summary>One text of the answer, trimmed, or empty when certcli has none or fails to give it.</summary>
    private static string TextOf(Func<string?> read)
    {
        try
        {
            return read()?.Trim() ?? string.Empty;
        }
        catch (COMException)
        {
            // A failing HRESULT on reading the text: the answer stands without it.
            return string.Empty;
        }
    }

    /// <summary>
    /// Every certificate in the PKCS#7, the issued one included: which of them a client is given,
    /// and in what order, is decided above the port.
    /// </summary>
    private static IReadOnlyList<byte[]> ChainOf(byte[] pkcs7)
    {
        SignedCms signedData = new();
        signedData.Decode(pkcs7);
        X509Certificate2Collection certificates = signedData.Certificates;

        try
        {
            return [.. certificates.Select(certificate => certificate.RawData)];
        }
        finally
        // Stryker disable once Block : disposing frees the handles early; no result depends on it
        {
            // Stryker disable once Block : disposing frees the handles early; no result depends on it
            foreach (X509Certificate2 certificate in certificates)
            {
                // Stryker disable once Statement : disposing frees the handles early; no result depends on it
                certificate.Dispose();
            }
        }
    }

    private void VerifyAdministrationAvailable()
    {
        try
        {
            interop.LoadAdministrationLibrary();
        }
        catch (COMException exception) when (exception.HResult == ClassNotRegistered)
        {
            throw new InvalidOperationException(
                "The AD CS administration library (certadm.dll, part of Windows Server) could not be loaded on this host " +
                $"(HRESULT 0x{exception.HResult:X8}), so no certificate could be revoked. Revocation needs it; " +
                "run the ACME Server on Windows Server, or set Acme:Revocation:Enabled to false.",
                exception);
        }
    }
}
