namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// What came back from a submission: the disposition, the request identifier the Certification
/// Authority assigned, its own message, and — when issued — the certificate and the chain it built.
/// </summary>
/// <remarks>
/// The chain is whatever the CA handed back with the certificate, in no particular order and
/// including the root; which certificates a client is given, and in what order, is decided above
/// the adapter by <see cref="IssuedCertificate"/>.
/// </remarks>
public sealed record CertificateSubmissionResult
{
    private CertificateSubmissionResult(
        SubmissionDisposition disposition,
        int requestId,
        string dispositionMessage,
        int lastStatus,
        byte[]? certificate,
        IReadOnlyList<byte[]>? chain)
    {
        Disposition = disposition;
        RequestId = requestId;
        DispositionMessage = dispositionMessage;
        LastStatus = lastStatus;
        Certificate = certificate;
        Chain = chain;
    }

    /// <summary>What the Certification Authority did with the request.</summary>
    public SubmissionDisposition Disposition { get; }

    /// <summary>The request identifier at the CA. Zero when the CA assigned none before failing.</summary>
    public int RequestId { get; }

    /// <summary>The CA's own words, in the CA's own locale. Empty when it had none.</summary>
    public string DispositionMessage { get; }

    /// <summary>
    /// The status the Certification Authority last reported, as an <c>HRESULT</c>. Zero when it
    /// reported none, and on an issued certificate. Unlike the message, this is the same value
    /// whatever locale the CA runs in, which is what makes a refusal worth explaining from
    /// (ADR 0042).
    /// </summary>
    public int LastStatus { get; }

    /// <summary>The issued certificate, DER encoded.</summary>
    public byte[]? Certificate { get; }

    /// <summary>The certificates in the chain the CA built, DER encoded, unordered, root included.</summary>
    public IReadOnlyList<byte[]>? Chain { get; }

    /// <summary>The CA issued a certificate, and handed back the chain as it built it.</summary>
    public static CertificateSubmissionResult Issued(int requestId, byte[] certificate, IReadOnlyList<byte[]> chain) =>
        new(SubmissionDisposition.Issued, requestId, string.Empty, lastStatus: 0, certificate, chain);

    /// <summary>The CA holds the request as a Pending Request.</summary>
    public static CertificateSubmissionResult Pending(int requestId, string dispositionMessage, int lastStatus) =>
        new(SubmissionDisposition.Pending, requestId, dispositionMessage, lastStatus, null, null);

    /// <summary>The CA refused the request, in its own words and with the status behind them.</summary>
    public static CertificateSubmissionResult Denied(int requestId, string dispositionMessage, int lastStatus) =>
        new(SubmissionDisposition.Denied, requestId, dispositionMessage, lastStatus, null, null);

    /// <summary>The CA reported an error, or a disposition the ACME Server has no use for.</summary>
    public static CertificateSubmissionResult Failed(int requestId, string dispositionMessage, int lastStatus) =>
        new(SubmissionDisposition.Failed, requestId, dispositionMessage, lastStatus, null, null);
}
