using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Revocation;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Revokes a certificate the Certification Authority issued for an Order and the ACME Server itself
/// rejected: one that failed verification against its Order (ADR 0014), or one nothing accounts for,
/// because it arrived after its Order had been failed as lost or its Issuance Record could not be
/// saved (ADR 0061). Part of <see cref="FinalizationOutcomeRecorder"/>, which audits what became of
/// the revocation, and it logs under the finalization's category; it is not the client's
/// revocation, <see cref="CertificateRevocation"/>.
/// </summary>
internal sealed class RejectedCertificateRevocation(
    ICertificationAuthorityClient certificationAuthority,
    IOptionsMonitor<RevocationOptions> revocationOptions,
    ManualCertificateActions manualActions,
    ILogger<OrderFinalization> logger)
{
    /// <summary>What the revocation of a certificate the ACME Server itself rejected reports when the CA revoked it.</summary>
    public const string RevokedOutcome = "Revoked";

    /// <summary>What it reports when the CA refused or could not be reached: the certificate stays valid and must be revoked by hand.</summary>
    public const string RevocationFailedOutcome = "RevocationFailed";

    /// <summary>
    /// What it reports when revocation is disabled (ADR 0004): nothing was attempted, the certificate
    /// stays valid, and the administrator revokes it with the Certification Authority's own tools.
    /// </summary>
    public const string RequiresManualRevocationOutcome = "RequiresManualRevocation";

    /// <summary>The ACME Server itself, as the party that asked for a revocation.</summary>
    public const string RevokedByAcmeServer = "AcmeServer";

    /// <summary>
    /// Revokes at the CA and says how it went, in the words the Audit Event carries. With revocation
    /// disabled (ADR 0004) nothing is attempted: the certificate is valid at the CA and an
    /// administrator must revoke it.
    /// </summary>
    /// <remarks>
    /// Deliberately takes no place in <see cref="CertificationAuthorityCallLimit"/> (ADR 0061): waiting
    /// for one could leave the rejected or unrecorded certificate valid in exactly the burst that
    /// fills the places. A certificate it does not revoke is reported for revocation by hand, as
    /// Admin Event 6016 (<see cref="ManualCertificateActions"/>).
    /// </remarks>
    public async Task<(string Outcome, string FailureReason)> RevokeAsync(
        Order order,
        string configurationString,
        IssuedCertificate issued,
        int requestId,
        ManualCertificateActionCause cause)
    {
        if (!revocationOptions.CurrentValue.Enabled)
        {
            OrderFinalization.Log.RevocationDisabled(logger, issued.SerialNumber, order.CertificationAuthorityName!);
            ReportForRevocationByHand(order, configurationString, issued, requestId, cause, RequiresManualRevocationOutcome);

            return (RequiresManualRevocationOutcome, string.Empty);
        }

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await certificationAuthority
                .RevokeCertificateAsync(configurationString, issued.SerialNumber, RevocationReason.Unspecified, CancellationToken.None)
                .ConfigureAwait(false);

            return (RevokedOutcome, string.Empty);
        }
        catch (Exception exception)
        {
            OrderFinalization.Log.RevocationFailed(
                logger,
                exception,
                issued.SerialNumber,
                order.CertificationAuthorityName!);
            ReportForRevocationByHand(order, configurationString, issued, requestId, cause, RevocationFailedOutcome);

            return (RevocationFailedOutcome, $"{EventFieldValues.HResult(exception.HResult)}: {exception.Message}");
        }
    }

    private void ReportForRevocationByHand(
        Order order,
        string configurationString,
        IssuedCertificate issued,
        int requestId,
        ManualCertificateActionCause cause,
        string outcome) =>
        manualActions.Report(new ManualCertificateAction(
            order.CertificationAuthorityName!,
            issued.SerialNumber,
            requestId,
            order.Id,
            cause,
            outcome,
            configurationString));
}
