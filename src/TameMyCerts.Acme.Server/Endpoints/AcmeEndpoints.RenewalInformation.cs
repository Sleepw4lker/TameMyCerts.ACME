using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Renewal;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Renewal;

namespace TameMyCerts.Acme.Server.Endpoints;

/// <summary>
/// Renewal information (RFC 9773), at a server-wide path because the certificate identifier names
/// the certificate wherever it was ordered.
/// </summary>
public static partial class AcmeEndpoints
{
    /// <summary>The route of renewal information for one certificate (RFC 9773).</summary>
    public const string RenewalInfoPattern = "/" + AcmeUrls.RenewalInfoPath + "/{certificateId}";

    /// <summary>
    /// How long a client is told to wait before asking again (RFC 9773 §4.3.2). Six hours: a
    /// Template Revision bump reaches a fleet within that plus the Renewal Window's own spread,
    /// and the resource is a cheap read that need not be polled faster.
    /// </summary>
    private static readonly TimeSpan s_renewalInformationRetryAfter = TimeSpan.FromHours(6);

    private static void MapRenewalInformationEndpoints(IEndpointRouteBuilder endpoints) =>
        endpoints.MapReadOnly(RenewalInfoPattern, GetRenewalInformation);

    /// <summary>
    /// RFC 9773 §4.2: an unauthenticated GET, since the window reveals nothing a client could not
    /// work out from the certificate and the answer is advice, never an obligation. A client
    /// without support keeps its certificate until expiry, so a Template Revision bump is not an
    /// enforcement mechanism (ADR 0012).
    /// </summary>
    private static async Task<IResult> GetRenewalInformation(
        string certificateId,
        HttpContext context,
        RenewalInformation renewal,
        CancellationToken cancellationToken)
    {
        if (!RenewalInformationCertificateId.TryParse(certificateId, out RenewalInformationCertificateId? id))
        {
            return AcmeResults.Problem(AcmeProblem.Malformed(
                $"'{ProblemDetail.Echo(certificateId)}' is not a certificate identifier. RFC 9773 §4.1 wants the base64url of the " +
                "certificate's authority key identifier, a dot, and the base64url of its serial number, without padding."));
        }

        RenewalWindow? window = await renewal.AdviseAsync(id, cancellationToken);

        if (window is null)
        {
            return AcmeResults.Problem(AcmeProblem.CertificateNotIssuedHere(
                "This ACME Server did not issue a certificate with that issuer key identifier and serial number, " +
                "so it holds no renewal information for it."));
        }

        RetryAfterHeader.Set(context.Response, s_renewalInformationRetryAfter);

        return AcmeResults.Json(AcmeRenewalInformationDocument.For(window));
    }
}
