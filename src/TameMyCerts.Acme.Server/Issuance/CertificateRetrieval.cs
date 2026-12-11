using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Retention;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Fetches a certificate back from its Certification Authority once the cached chain is gone
/// (ADR 0022), by the request identifier the Issuance Record holds, at the Certification Authority
/// that issued it wherever it is now (ADR 0022) — request identifiers are unique per CA only — and arranges what came back for delivery, or
/// says why it cannot be delivered in the words the client is told.
/// </summary>
/// <remarks>
/// <para>
/// The chain is whatever the Certification Authority builds now, which after it renewed its own
/// certificate is fresher than the one delivered at issuance; that is expected, and not worked
/// around, since pinning the original would mean storing it forever. The certificate itself is
/// held to the thumbprint on the record: the leaf is byte for byte the one issued, or nothing is
/// delivered.
/// </para>
/// <para>
/// Two ways of not having it are told apart, because a client should retry one and not the
/// other: a Certification Authority that could not be reached (ADR 0061's transport failures, and
/// nothing else) is transient, 503 with a wait; a
/// request the Certification Authority no longer holds an issued certificate under is
/// permanent, 404, since routine housekeeping removes expired requests and nothing keeps a copy.
/// </para>
/// <para>
/// The call is not cancelled with the request: a COM call cannot be interrupted once started, and
/// a client that gave up costs the CA the same round trip either way. What came back is not
/// cached again, so that old certificate URLs cannot grow the database back.
/// </para>
/// </remarks>
public sealed partial class CertificateRetrieval(
    ICertificationAuthorityClient certificationAuthority,
    IssuingCertificationAuthorityAddress issuingAddress,
    CertificationAuthorityCallLimit callLimit,
    CertificationAuthorityAnswerMonitor answers,
    AcmeUrls urls,
    IOptionsMonitor<RetentionOptions> retention,
    ILogger<CertificateRetrieval> logger)
{
    /// <summary>
    /// Asks the Certification Authority named on the Issuance Record for the certificate again and
    /// returns its PEM chain, or the problem the client is told when it cannot be delivered.
    /// </summary>
    /// <param name="record">The Issuance Record whose cached chain has been discarded.</param>
    public async Task<CertificateRetrievalResult> RetrieveAsync(IssuanceRecord record)
    {
        RetrievedCertificate? retrieved;
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        string configurationString = await issuingAddress.ResolveAsync(record).ConfigureAwait(false);

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            using IDisposable place = await callLimit.EnterAsync(configurationString, CancellationToken.None).ConfigureAwait(false);
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            retrieved = await certificationAuthority
                .RetrieveCertificateAsync(configurationString, record.RequestId, CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (CertificationAuthorityBusyException)
        {
            // Nothing was sent. The Certification Authority is answering other calls, not
            // unreachable, and the same download may be asked for again (ADR 0061).
            Log.RetrievalBusy(logger, record.SerialNumber, record.RequestId, record.CertificationAuthorityName);

            return CertificateRetrievalResult.Refused(
                AcmeProblem.Unavailable(
                    "The Certification Authority is busy and the certificate could not be retrieved from it now. " +
                    $"The ACME Server no longer holds a copy of its own. {AcmeProblem.CauseForAdministrators}").LoggedAtItsSource());
        }
        catch (CertificationAuthorityUnreachableException exception)
        {
            // Only a call that never reached the Certification Authority is a wait. Anything else
            // (a misconfigured identity, a fault in the adapter) is not going to pass with time,
            // and goes on to the global handler as a 500 with a correlation identifier.
            Log.RetrievalFailed(
                logger,
                exception,
                record.SerialNumber,
                record.RequestId,
                record.CertificationAuthorityName);

            return CertificateRetrievalResult.Refused(
                AcmeProblem.Unavailable(
                    $"The Certification Authority {record.CertificationAuthorityName} could not be reached to retrieve this " +
                    $"certificate. The ACME Server no longer holds a copy of its own. {AcmeProblem.CauseForAdministrators}").LoggedAtItsSource());
        }

        if (retrieved is null)
        {
            Log.NoLongerHeld(
                logger,
                record.CertificationAuthorityName,
                record.RequestId,
                record.SerialNumber,
                retention.CurrentValue.CertificateChainCache);

            return CertificateRetrievalResult.Refused(new AcmeProblem
            {
                Type = AcmeProblemTypes.ResourceNotFound,
                Status = StatusCodes.Status404NotFound,
                Detail =
                    $"The certificate at '{urls.Certificate(record.Id)}' is no longer held anywhere: the ACME Server keeps a " +
                    "copy only for a period after issuance that its administrators set, and Certification Authority " +
                    $"{record.CertificationAuthorityName} no longer holds it. Place a new Order.",
            });
        }

        using var issued = IssuedCertificate.Load(retrieved.Certificate, retrieved.Chain);

        if (!string.Equals(issued.Thumbprint, record.CertificateThumbprint, StringComparison.Ordinal))
        {
            Log.ThumbprintMismatch(
                logger,
                record.CertificationAuthorityName,
                issued.SerialNumber,
                record.RequestId,
                record.SerialNumber);

            answers.Record(
                AdminEvents.CertificationAuthorityHeldCertificateDiffers,
                record.CertificationAuthorityName,
                record.CertificateTemplateName,
                record.RequestId,
                hResult: 0,
                $"The Certification Authority holds certificate {issued.SerialNumber} under the request; the Issuance Record says certificate {record.SerialNumber} was issued.",
                record.OrderId);

            return CertificateRetrievalResult.Refused(AcmeProblem.Internal(
                $"The certificate Certification Authority {record.CertificationAuthorityName} holds for this one is not the " +
                $"one this ACME Server issued, so it is not delivered. {AcmeProblem.CauseForAdministrators}")
                .LoggedAtItsSource());
        }

        return CertificateRetrievalResult.Retrieved(issued.PemChain);
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Retrieving certificate {SerialNumber} (request {RequestId}) from Certification Authority {CertificationAuthority} " +
                "was not attempted: every call this ACME Server allows in flight to it was busy for longer than it waits. " +
                "The client was told to retry.")]
        public static partial void RetrievalBusy(
            ILogger logger,
            string serialNumber,
            int requestId,
            string certificationAuthority);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Retrieving certificate {SerialNumber} (request {RequestId}) from Certification Authority {CertificationAuthority} failed.")]
        public static partial void RetrievalFailed(
            ILogger logger,
            Exception exception,
            string serialNumber,
            int requestId,
            string certificationAuthority);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Certification Authority {CertificationAuthority} no longer holds an issued certificate under request {RequestId} " +
                "(certificate {SerialNumber}), whose cached chain was discarded when its period ran out " +
                "(Acme:Retention:CertificateChainCache, now {CertificateChainCache}); it cannot be delivered again.")]
        public static partial void NoLongerHeld(
            ILogger logger,
            string certificationAuthority,
            int requestId,
            string serialNumber,
            TimeSpan certificateChainCache);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Certification Authority {CertificationAuthority} holds certificate {HeldSerialNumber} under request {RequestId}, " +
                "but the Issuance Record says certificate {SerialNumber} was issued for it. Not delivered.")]
        public static partial void ThumbprintMismatch(
            ILogger logger,
            string certificationAuthority,
            string heldSerialNumber,
            int requestId,
            string serialNumber);
    }
}
