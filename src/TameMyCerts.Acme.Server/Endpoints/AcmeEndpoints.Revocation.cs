using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Protocol.Jws;
using TameMyCerts.Acme.Server.RateLimiting;
using TameMyCerts.Acme.Server.Revocation;

namespace TameMyCerts.Acme.Server.Endpoints;

/// <summary>Revocation, which follows the Account and so lives at a server-wide path.</summary>
public static partial class AcmeEndpoints
{
    /// <summary>The route of revokeCert (RFC 8555 §7.6).</summary>
    public const string RevokeCertPattern = "/" + AcmeUrls.RevokeCertPath;

    private static void MapRevocationEndpoints(IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost(RevokeCertPattern, RevokeCertificate);
        MapPlainGetRefusal(endpoints, RevokeCertPattern, PostOnlyRefusal);
    }

    /// <summary>
    /// RFC 8555 §7.6. Signed by an Account (<c>kid</c>) or with the certificate's own key
    /// (<c>jwk</c>); the request is read the same way either way, and who may revoke what is
    /// decided above. A success is a bare 200, which is all the RFC gives a client to look for.
    /// Relying parties keep trusting the certificate until the Certification Authority's next
    /// CRL is published (ADR 0015).
    /// </summary>
    /// <remarks>
    /// Because <c>jwk</c> is accepted here, a caller needs no Account at all: any key it generated,
    /// over any certificate it made. Such a request verifies cleanly and then fails to find an
    /// Issuance Record, which is an Audit Event (ADR 0004) — so without a limit it is a way to mint
    /// Audit Events at line rate and drive the audit channel to Wrap Pressure. The limit is counted
    /// against the client address, for want of an Account, and spent only on that refusal, so a
    /// compromise response revoking many certificates at once is never throttled (ADR 0049).
    /// </remarks>
    private static async Task<IResult> RevokeCertificate(
        HttpContext context,
        JwsRequestReader reader,
        CertificateRevocation revocation,
        CancellationToken cancellationToken)
    {
        JwsReadResult read = await reader.ReadAsync(context, JwsKeySource.ExistingAccountOrEmbeddedKey, cancellationToken);

        if (!read.IsVerified)
        {
            return AcmeResults.Problem(context, read.Problem);
        }

        if (!AcmePayload.TryRead(read.Request.Payload, out RevokeCertificateRequest? request, out AcmeProblem? problem)
            || !request.TryReadReason(out RevocationReason reason, out problem)
            || !request.TryReadCertificate(out X509Certificate2? certificate, out problem))
        {
            return AcmeResults.Problem(problem);
        }

        using (certificate)
        {
            AcmeProblem? refused = await revocation.RevokeAsync(
                read.Request, certificate, reason, AcmeRateLimiter.AddressOf(context), cancellationToken);

            if (refused is null)
            {
                return Results.Ok();
            }

            return AcmeResults.Problem(context, refused);
        }
    }
}
