using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Puts the Request Agent Signature on an Order's CSR at finalize, or says that it could not, with
/// what a failure sets off done here (ADR 0042). Part of <see cref="OrderFinalization"/>, and it
/// logs under its category.
/// </summary>
public sealed class RequestAgentSignature(
    IRequestAgentCertificateStore requestAgentCertificates,
    RequestAgentSigningConditions signingConditions,
    DiscoveryRefreshRequest discoveryRefresh,
    CorrelationContext correlation,
    ILogger<OrderFinalization> logger)
{
    /// <summary>
    /// Puts the Request Agent Signature on the CSR, or says why it could not be put there. The
    /// certificate discovery resolved can have left the store since (an autoenrolled renewal
    /// archives it), or its key can have become unusable. Nothing has been written or sent then, so
    /// the Order stays ready; the failure is logged with the certificate and the reason, writes no
    /// Audit Event since no Certification Authority is involved but raises Admin Event 6527 for the
    /// certificate, which the next signature with it clears, and brings the next discovery refresh
    /// forward to pick up a renewed certificate.
    /// </summary>
    /// <param name="order">The Order being finalized, which the log line names.</param>
    /// <param name="thumbprint">The thumbprint of the Request Agent Certificate discovery resolved.</param>
    /// <param name="request">The CSR to sign.</param>
    /// <param name="signedRequest">The signed request, or null when it could not be signed.</param>
    /// <returns>Whether the request was signed.</returns>
    public bool TrySign(Order order, string thumbprint, CertificateSigningRequest request, [NotNullWhen(true)] out byte[]? signedRequest)
    {
        try
        {
            signedRequest = requestAgentCertificates.SignRequest(thumbprint, request.Bytes);
            signingConditions.Succeeded(thumbprint, correlation.Current);

            return true;
        }
        catch (Exception exception)
        {
            OrderFinalization.Log.RequestAgentSigningFailed(logger, exception, order.Id, thumbprint, exception.Message);
            signingConditions.Failed(thumbprint, exception.Message, correlation.Current);
            discoveryRefresh.Request();
            signedRequest = null;

            return false;
        }
    }
}
