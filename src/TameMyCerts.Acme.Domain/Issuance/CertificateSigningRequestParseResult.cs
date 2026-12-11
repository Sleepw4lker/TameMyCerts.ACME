using System.Diagnostics.CodeAnalysis;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>Either the CSR as read, or the detail of the <c>badCSR</c> problem document that refuses it.</summary>
public sealed record CertificateSigningRequestParseResult
{
    private CertificateSigningRequestParseResult(CertificateSigningRequest? request, string? detail, Exception? cause)
    {
        Request = request;
        Detail = detail;
        Cause = cause;
    }

    /// <summary>The CSR as read. Null when it was rejected.</summary>
    public CertificateSigningRequest? Request { get; }

    /// <summary>The detail of the <c>badCSR</c> problem document, worded for the client. Null when the CSR was read.</summary>
    public string? Detail { get; }

    /// <summary>
    /// What the platform threw when it refused the CSR, if anything: for the Diagnostic Log, never
    /// for the <see cref="Detail"/>, which carries no exception text (ADR 0086).
    /// </summary>
    public Exception? Cause { get; }

    /// <summary>Whether the CSR was read, in which case <see cref="Request"/> is set; otherwise <see cref="Detail"/> is.</summary>
    [MemberNotNullWhen(true, nameof(Request))]
    [MemberNotNullWhen(false, nameof(Detail))]
    public bool IsValid => Request is not null;

    /// <summary>A CSR that was read.</summary>
    public static CertificateSigningRequestParseResult Valid(CertificateSigningRequest request) => new(request, null, null);

    /// <summary>A CSR refused for the reason given.</summary>
    /// <param name="detail">Why, worded for the client.</param>
    /// <param name="cause">What the platform threw, for the Diagnostic Log.</param>
    public static CertificateSigningRequestParseResult Rejected(string detail, Exception? cause = null) => new(null, detail, cause);
}
