using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Ports;

/// <summary>
/// The port onto ADCS: submission, retrieval, revocation and dispositions.
/// </summary>
/// <remarks>
/// <para>
/// The adapter behind this port speaks COM to the Certification Authority and is excluded from
/// coverage, because it contains no logic (ADR 0010). Every operation is a keyed one — submit a
/// request, deny or revoke by identifier — and never a query against the CA database (ADR 0019).
/// </para>
/// <para>
/// Request identifiers are unique per Certification Authority only, so every operation after
/// submission is addressed by the configuration string the submission went to.
/// </para>
/// <para>
/// Whatever the Certification Authority says about a request comes back in the CA's own locale,
/// and the text for a status code in this machine's; neither is translated, and both are passed
/// through to the client in the problem document as they are.
/// </para>
/// </remarks>
public interface ICertificationAuthorityClient
{
    /// <summary>
    /// Enumerates the Certification Authorities ADCS lists for the forest and replaces what
    /// <see cref="GetConfigurationStringAsync"/> answers from. Called once per probe round, so a
    /// renamed, moved or removed Certification Authority is picked up within one round.
    /// </summary>
    Task RefreshConfigurationStringsAsync(CancellationToken cancellationToken);

    /// <summary>
    /// The names the last enumeration found more than one Certification Authority under, none of
    /// which is addressed by that name. Empty until the first enumeration, and while there is none.
    /// </summary>
    IReadOnlyList<CertificationAuthorityNameCollision> NameCollisions { get; }

    /// <summary>
    /// Returns the Certification Authority's configuration string, in the <c>host\CA name</c> form
    /// ADCS uses to address it, for the Certification Authority discovery knows by that name. Answered from the last
    /// enumeration; a name it does not hold costs one new enumeration.
    /// </summary>
    Task<string> GetConfigurationStringAsync(string certificationAuthorityName, CancellationToken cancellationToken);

    /// <summary>
    /// Returns every configuration string the last enumeration found for the Certification
    /// Authority of that name, in the order ADCS listed them, and none when it found none: where a
    /// Certification Authority is now, for a certificate it issued at an address that may since
    /// have changed (ADR 0022). Answered from the last enumeration only, never by a new one, so
    /// that a name no Certification Authority bears any more costs no directory round trip per
    /// request.
    /// </summary>
    Task<IReadOnlyList<string>> FindConfigurationStringsAsync(string certificationAuthorityName, CancellationToken cancellationToken);

    /// <summary>
    /// Submits a CSR, byte for byte, naming the Certificate Template by its <c>cn</c>, and returns
    /// what the Certification Authority decided. The disposition is what carries the verdict:
    /// ADCS reports success on a denied request. Fails with <see cref="CertificationAuthorityUnreachableException"/>
    /// when the call never reached the Certification Authority, and with
    /// <see cref="EnrollmentRefusedException"/> when it Refuses the Enrollment Identity.
    /// </summary>
    Task<CertificateSubmissionResult> SubmitAsync(CertificateSubmission submission, CancellationToken cancellationToken);

    /// <summary>
    /// Fetches back a certificate this ACME Server had issued, by the request identifier the
    /// Certification Authority assigned at submission: a lookup by the CA database's own primary
    /// key, which is the one kind of read ADR 0019 permits, for the certificate resource once
    /// the cached chain is gone (ADR 0022). Returns null when the Certification Authority no
    /// longer holds the request — routine housekeeping removes expired ones — or holds no issued
    /// certificate under it; a revoked certificate is still returned. Fails with
    /// <see cref="CertificationAuthorityUnreachableException"/> when the call never reached the
    /// Certification Authority; any other failure is the Certification Authority's own and is left
    /// as it came.
    /// </summary>
    Task<RetrievedCertificate?> RetrieveCertificateAsync(string configurationString, int requestId, CancellationToken cancellationToken);

    /// <summary>
    /// The Connect-Only Probe: establishes a connection to the Certification Authority without
    /// submitting anything, reads its name and then the Certificate Templates it has loaded (ADR
    /// 0061). Fails the way a submission would if it cannot reach it, and with
    /// <see cref="EnrollmentRefusedException"/> when it Refuses the Enrollment Identity, which the
    /// read of its name is subject to as a submission is. A list of templates that cannot be read
    /// after the name was is not a failure: the probe says so and returns.
    /// </summary>
    Task<CertificationAuthorityProbe> ProbeAsync(string configurationString, CancellationToken cancellationToken);

    /// <summary>
    /// Revokes an issued certificate by serial number, given as the platform prints it (uppercase
    /// hex); the adapter spells it the way the CA expects. Needs CA officer rights, never
    /// Administrator (ADR 0004); an identity without them fails with a message naming the right.
    /// </summary>
    Task RevokeCertificateAsync(
        string configurationString,
        string serialNumber,
        RevocationReason reason,
        CancellationToken cancellationToken);

    /// <summary>
    /// The Administration Probe: opens the administration interface revocation goes through and
    /// reads the Certification Authority's name over it, which changes nothing at the CA (ADR 0004).
    /// Returns when the interface answered. Fails when it cannot be reached — the case a firewall
    /// that lets DCOM through and blocks TCP 445 produces, which the Connect-Only Probe cannot see --
    /// with the transport's own words in the message. When the Certification Authority answers and
    /// refuses the Enrollment Identity the read, because it lacks the officer right, it throws
    /// <see cref="AdministrationDeniedException"/>.
    /// </summary>
    Task ProbeAdministrationAsync(string configurationString, CancellationToken cancellationToken);

    /// <summary>
    /// Fails, with a message naming the administration library (certadm.dll, part of Windows Server)
    /// and the HRESULT, when revocation is impossible on this host because the library
    /// cannot be loaded.
    /// Connects to nothing.
    /// </summary>
    Task VerifyAdministrationAvailableAsync(CancellationToken cancellationToken);
}
