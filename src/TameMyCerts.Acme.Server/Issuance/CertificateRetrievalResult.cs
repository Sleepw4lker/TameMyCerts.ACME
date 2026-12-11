using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// How fetching a certificate back from the Certification Authority ended (ADR 0022): with the
/// chain to deliver, or with the problem document that says why it could not be had — which, when
/// the condition is transient, carries how long a client should wait before asking again.
/// </summary>
public sealed record CertificateRetrievalResult
{
    private CertificateRetrievalResult(string? certificateChainPem, AcmeProblem? problem)
    {
        CertificateChainPem = certificateChainPem;
        Problem = problem;
    }

    /// <summary>The chain as the Certification Authority builds it now, leaf first, ready to serve.</summary>
    public string? CertificateChainPem { get; }

    /// <summary>Why the certificate cannot be delivered, in the words the client is told.</summary>
    public AcmeProblem? Problem { get; }

    /// <summary>Whether there is a chain to deliver.</summary>
    [MemberNotNullWhen(true, nameof(CertificateChainPem))]
    [MemberNotNullWhen(false, nameof(Problem))]
    public bool IsRetrieved => Problem is null;

    /// <summary>The Certification Authority handed the certificate back, and this is its chain.</summary>
    public static CertificateRetrievalResult Retrieved(string certificateChainPem) =>
        new(certificateChainPem, problem: null);

    /// <summary>
    /// The certificate cannot be delivered; the problem carries a <see cref="AcmeProblem.RetryAfter"/>
    /// when asking again later may succeed.
    /// </summary>
    public static CertificateRetrievalResult Refused(AcmeProblem problem) =>
        new(certificateChainPem: null, problem);
}
