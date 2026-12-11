using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>The payload of a finalize request (RFC 8555 §7.4): the CSR, DER encoded as base64url.</summary>
public sealed class FinalizeRequest
{
    /// <summary>The CSR as the client sent it: DER, base64url-encoded without padding.</summary>
    [JsonPropertyName("csr")]
    public string? Csr { get; set; }

    /// <summary>Reads the CSR, or the <c>badCSR</c> problem document that refuses it.</summary>
    /// <param name="support">What this host can verify, which a CSR for an ML-DSA key is judged against.</param>
    /// <param name="request">The CSR as read.</param>
    /// <param name="problem">What refuses it.</param>
    public bool TryReadCertificateSigningRequest(
        IKeyAlgorithmSupport support,
        [NotNullWhen(true)] out CertificateSigningRequest? request,
        [NotNullWhen(false)] out AcmeProblem? problem)
    {
        request = null;

        if (string.IsNullOrEmpty(Csr))
        {
            problem = BadCsr("The finalize request must carry the CSR in its 'csr' member.");

            return false;
        }

        if (!StrictBase64Url.TryDecode(Csr, out byte[]? bytes))
        {
            problem = BadCsr("The 'csr' member is not base64url. RFC 8555 §7.4 asks for the DER encoding, base64url with no padding.");

            return false;
        }

        CertificateSigningRequestParseResult parsed = CertificateSigningRequest.Parse(bytes, support);

        if (!parsed.IsValid)
        {
            problem = BadCsr(parsed.Detail) with { Cause = parsed.Cause };

            return false;
        }

        request = parsed.Request;
        problem = null;

        return true;
    }

    private static AcmeProblem BadCsr(string detail) => new()
    {
        Type = AcmeProblemTypes.BadCsr,
        Status = StatusCodes.Status400BadRequest,
        Detail = detail,
    };
}
