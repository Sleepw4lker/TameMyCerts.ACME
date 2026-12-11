using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The payload of a revocation request (RFC 8555 §7.6): the certificate, DER encoded as base64url,
/// and optionally the reason.
/// </summary>
public sealed class RevokeCertificateRequest
{
    /// <summary>The certificate to revoke, DER encoded as base64url.</summary>
    [JsonPropertyName("certificate")]
    public string? Certificate { get; set; }

    /// <summary>The revocation reason code (RFC 5280 §5.3.1), or null for unspecified.</summary>
    [JsonPropertyName("reason")]
    public int? Reason { get; set; }

    /// <summary>Reads the certificate, which the caller owns, or the <c>malformed</c> problem document that refuses it.</summary>
    public bool TryReadCertificate(
        [NotNullWhen(true)] out X509Certificate2? certificate,
        [NotNullWhen(false)] out AcmeProblem? problem)
    {
        certificate = null;

        if (string.IsNullOrEmpty(Certificate))
        {
            problem = AcmeProblem.Malformed("The revocation request must carry the certificate in its 'certificate' member.");

            return false;
        }

        if (!StrictBase64Url.TryDecode(Certificate, out byte[]? bytes))
        {
            problem = AcmeProblem.Malformed(
                "The 'certificate' member is not base64url. RFC 8555 §7.6 asks for the DER encoding, base64url with no padding.");

            return false;
        }

        try
        {
            certificate = DerCertificate.Load(bytes);
        }
        catch (CryptographicException)
        {
            problem = AcmeProblem.Malformed("The 'certificate' member is not a DER encoded X.509 certificate.");

            return false;
        }

        problem = null;

        return true;
    }

    /// <summary>
    /// Reads the reason, unspecified when absent, or the <c>badRevocationReason</c> problem
    /// document that refuses one this ACME Server does not accept.
    /// </summary>
    public bool TryReadReason(out RevocationReason reason, [NotNullWhen(false)] out AcmeProblem? problem)
    {
        int code = Reason ?? (int)RevocationReason.Unspecified;

        if (RevocationReasons.TryAccept(code, out reason))
        {
            problem = null;

            return true;
        }

        problem = new AcmeProblem
        {
            Type = AcmeProblemTypes.BadRevocationReason,
            Status = StatusCodes.Status400BadRequest,
            Detail = $"Revocation reason {RevocationReasons.Describe(code)} is not one this ACME Server accepts. " +
                $"Use one of the RFC 5280 §5.3.1 codes {string.Join(", ", RevocationReasons.Accepted.SkipLast(1).Select(RevocationReasons.Describe))} " +
                $"or {RevocationReasons.Describe(RevocationReasons.Accepted[^1])}, or omit the reason.",
        };

        return false;
    }
}
