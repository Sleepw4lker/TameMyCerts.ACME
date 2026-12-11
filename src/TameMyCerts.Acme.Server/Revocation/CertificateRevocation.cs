using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Protocol.Jws;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Revocation;

/// <summary>
/// Revokes a certificate this ACME Server issued, at its Certification Authority, for a caller
/// entitled to ask (RFC 8555 §7.6): the Account that ordered it, an Account holding a valid
/// Authorization for every Identifier in it, or whoever signs with the certificate's own key.
/// </summary>
/// <remarks>
/// <para>
/// Revocation is opt-in (<see cref="RevocationOptions.Enabled"/>, ADR 0004): while it is off every
/// request is refused as <c>unauthorized</c>, whoever signed it, and nothing else here runs. While it
/// is on and this host cannot load the AD CS administration library, every request is refused as
/// <c>revocationUnavailable</c> the same way (<see cref="AdministrationLibraryCheck"/>, ADR 0015).
/// </para>
/// <para>
/// Every path is gated on an Issuance Record for the very certificate presented, matched by its
/// thumbprint (ADR 0004): an HTTP-facing service holding officer rights must not become a way to
/// revoke anything else at the CA, however well the caller can prove possession of a key.
/// </para>
/// <para>
/// A revocation the CA has performed is a fact about the CA database; relying parties learn of it
/// at the next CRL publication, and nothing here shortens that (ADR 0015). The record is marked
/// after the CA has revoked, never before, so that a failure at the CA leaves the client free to
/// try again.
/// </para>
/// <para>
/// What follows the CA's revocation follows it whatever the database does (ADR 0004). The mark is
/// a conditional update of its own, so that of two requests that both reached the CA exactly one
/// marks the record and is audited, and the other is answered <c>alreadyRevoked</c>. The Audit
/// Event is written once the mark has been attempted, whether or not it could be written. The
/// ordering Account's Authorizations come after the mark, each saved on its own. A write that
/// fails is logged, and the client is told the certificate is revoked all the same.
/// </para>
/// <para>
/// A revocation performed, one refused for want of an Issuance Record, and one the Certification
/// Authority failed are Audit Events (ADR 0009). The other refusals — the wrong key, another Account's certificate — are not: they
/// change nothing about trust, and the refusal a client is told is in the Diagnostic Log.
/// </para>
/// <para>
/// That second Audit Event is why this resource is rate limited (ADR 0049). Signing with the
/// certificate's own key needs no Account, so any key over any self-made certificate reaches the
/// no-record branch below, and without a limit the audit channel could be filled from outside at
/// line rate. The limit is counted against the client address, for want of an Account to count it
/// against, and only on that refusal: a compromise response revoking many certificates at once
/// spends nothing. The permit is taken before the refusal's Audit Event is written, and a refusal
/// that finds none left is answered <c>rateLimited</c> without one, so a burst of requests in
/// flight together writes no more Audit Events than the window holds permits.
/// </para>
/// </remarks>
public sealed partial class CertificateRevocation(
    IssuanceRecordStore records,
    AuthorizationStore authorizations,
    ICertificationAuthorityClient certificationAuthority,
    IssuingCertificationAuthorityAddress issuingAddress,
    CertificationAuthorityCallLimit callLimit,
    IOptionsMonitor<RevocationOptions> options,
    AdministrationLibraryCheck administrationLibrary,
    RevocationRefusalRateLimiter refusals,
    TimeProvider clock,
    IAuditSink audit,
    CorrelationContext correlation,
    ILogger<CertificateRevocation> logger)
{
    /// <summary>Who asked, as the Audit Event records it: the Account that ordered the certificate.</summary>
    public const string RevokedByOrderingAccount = "OrderingAccount";

    /// <summary>An Account holding a valid Authorization for every name in the certificate (RFC 8555 §7.6).</summary>
    public const string RevokedByAuthorizedAccount = "AuthorizedAccount";

    /// <summary>Whoever signed with the certificate's own private key.</summary>
    public const string RevokedByCertificateKey = "CertificateKey";

    /// <summary>Why a revocation was refused and audited: no Issuance Record for the certificate presented (ADR 0004).</summary>
    public const string RefusedForNoIssuanceRecord = "NoIssuanceRecord";

    /// <summary>Revokes, and returns null; or returns the problem document that refuses the request.</summary>
    /// <param name="request">The verified JWS, which names the Account or carries the certificate's own key.</param>
    /// <param name="certificate">The certificate the request asked to have revoked.</param>
    /// <param name="reason">The revocation reason the request gave.</param>
    /// <param name="address">
    /// The partition key of the client address, which the refusal limit counts against: an IPv6
    /// client per /64, as every other address-scoped limit counts it (ADR 0049).
    /// </param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    public async Task<AcmeProblem?> RevokeAsync(
        VerifiedJws request,
        X509Certificate2 certificate,
        RevocationReason reason,
        string address,
        CancellationToken cancellationToken)
    {
        // Before anything is looked up or counted: a server that does not revoke has no Issuance
        // Record to consult and no refusal worth an Audit Event, and the answer is the same for
        // every form of the request (ADR 0004).
        if (!options.CurrentValue.Enabled)
        {
            return AcmeProblem.Unauthorized(
                "Revocation through ACME is disabled on this server. Ask the PKI administrator to revoke the " +
                "certificate at the Certification Authority.");
        }

        // Enabled, and this host cannot revoke (ADR 0015): answered as alike for every request as
        // the switch is, before anything is looked up, since nothing could be revoked whatever
        // the lookup found. The Readiness Report and Admin Event 6393 say why.
        if (administrationLibrary.IsUnavailable)
        {
            return AcmeProblem.RevocationUnavailable();
        }

        string thumbprint = IssuedCertificate.ThumbprintOf(certificate);

        // The window is looked at before the lookup, so that a caller already over the limit is
        // refused without the lookup being done. A lookup that finds no Issuance Record takes a
        // permit before the Audit Event is written, and that permit decides whether it is: requests
        // in flight together all found the window open, and only as many of them as it holds
        // permits are audited. Either refusal is told how long is left in the window (ADR 0049).
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        FailureLimitOutcome<IssuanceRecord?> lookup = await refusals
            .CountFailureAsync(
                address,
                lookupCancellation => records.FindByCertificateThumbprintAsync(thumbprint, lookupCancellation),
                found => found is null,
                cancellationToken)
            .ConfigureAwait(false);

        if (lookup.IsRefused)
        {
            return lookup.Refusal;
        }

        IssuanceRecord? record = lookup.Result;

        if (record is null)
        {
            audit.Write(AuditEvents.RevocationRefusedEvent(
                AuditEnvelope.ForAccount(correlation.Current, request.Account?.Thumbprint ?? string.Empty, request.Account?.Id ?? string.Empty),
                certificate.SerialNumber,
                IssuedCertificate.IssuerKeyIdentifierOf(certificate),
                thumbprint,
                request.Key.Thumbprint,
                RefusedForNoIssuanceRecord));

            return AcmeProblem.CertificateNotIssuedHere(
                "This ACME Server did not issue this certificate, so it will not revoke it. Only a certificate " +
                "obtained through this ACME Server can be revoked here; anything else is for the Certification " +
                "Authority's administrators.");
        }

        string revokedBy;
        IReadOnlySet<Identifier>? controlledNames = null;

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent (on the lookup of the names the Account controls)
        if (request.Account is null)
        {
            if (!request.Key.IsKeyOf(certificate.PublicKey))
            {
                return AcmeProblem.Unauthorized(
                    "The key in 'jwk' is not the certificate's key. Sign the request with the certificate's own private " +
                    "key, or with the Account that ordered it by 'kid'.");
            }

            revokedBy = RevokedByCertificateKey;
        }
        else if (string.Equals(record.AccountId, request.Account.Id, StringComparison.Ordinal))
        {
            revokedBy = RevokedByOrderingAccount;
        }
        else if (await ControlledNamesAsync(request.Account, certificate, cancellationToken).ConfigureAwait(false) is { } names)
        {
            revokedBy = RevokedByAuthorizedAccount;
            controlledNames = names;
        }
        else
        {
            return AcmeProblem.Unauthorized(
                "This certificate was ordered by another Account, and this Account holds no valid Authorization for " +
                "every name in it. Revoke it with the Account that ordered it, prove control of every name first, or " +
                "sign the request with the certificate's own private key in 'jwk'.");
        }

        // Before anything is sent to the Certification Authority: an Account that only proved
        // control of the names cannot credibly assert a compromise of a key it never saw. Refused
        // rather than replaced, since no reason is ever replaced.
        if (controlledNames is not null && reason is not (RevocationReason.Unspecified or RevocationReason.CessationOfOperation))
        {
            return new AcmeProblem
            {
                Type = AcmeProblemTypes.BadRevocationReason,
                Status = StatusCodes.Status400BadRequest,
                Detail = $"Revocation reason {(int)reason} is not one this Account may give. An Account that did not order the " +
                    "certificate may revoke it only for cessation of operation: use reason " +
                    $"{(int)RevocationReason.CessationOfOperation} (cessationOfOperation) or {(int)RevocationReason.Unspecified} " +
                    "(unspecified), or omit the reason.",
            };
        }

        if (record.IsRevoked)
        {
            return AlreadyRevoked();
        }

        // Where the issuing Certification Authority is now, which after a move to another host is
        // not where it issued the certificate (ADR 0022).
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        string configurationString = await issuingAddress.ResolveAsync(record).ConfigureAwait(false);

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            using IDisposable place = await callLimit.EnterAsync(configurationString, CancellationToken.None).ConfigureAwait(false);
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await certificationAuthority
                .RevokeCertificateAsync(configurationString, record.SerialNumber, reason, CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (CertificationAuthorityBusyException)
        {
            // There is no other Certification Authority to ask: a certificate is revoked where it was
            // issued. Nothing was sent, so nothing was revoked and nothing failed at the
            // Certification Authority, which is why there is no Audit Event 3000 (ADR 0061).
            Log.RevocationBusy(logger, record.SerialNumber, record.CertificationAuthorityName);

            return AcmeProblem.Unavailable(
                "The Certification Authority that issued this certificate is busy. The certificate has not been revoked; " +
                $"send the same request again. {AcmeProblem.CauseForAdministrators}").LoggedAtItsSource();
        }
        catch (Exception exception)
        {
            Log.RevocationFailed(
                logger,
                exception,
                record.SerialNumber,
                record.CertificationAuthorityName);

            // The certificate is still valid although its holder asked to revoke it, which only
            // the audit channel can tell an operator who does not read the Diagnostic Log. The
            // client is told nothing of the PKI (ADR 0086), only the operator is.
            audit.Write(AuditEvents.CertificationAuthorityRevocationFailedEvent(
                Envelope(request, record),
                record.SerialNumber,
                record.IssuerKeyIdentifier,
                record.CertificateThumbprint,
                record.OrderId,
                reason,
                revokedBy,
                record.AccountId,
                exception.HResult,
                exception.Message));

            return AcmeProblem.Internal(
                $"Certification Authority {record.CertificationAuthorityName} could not be reached or refused the " +
                $"revocation. The certificate has not been revoked; try again later. {AcmeProblem.CauseForAdministrators}")
                .LoggedAtItsSource();
        }

        DateTime now = clock.GetUtcNow().UtcDateTime;
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        Mark mark = await MarkAsync(record, reason, now).ConfigureAwait(false);

        if (mark is Mark.AlreadySet)
        {
            // Another request read the record unrevoked as well, reached the Certification
            // Authority too, and marked the record first. Its revocation, with its reason, is the
            // one recorded and audited; this one is answered as a repeat and audited no second time.
            Log.RevocationRaced(logger, record.SerialNumber, record.CertificationAuthorityName, reason);

            return AlreadyRevoked();
        }

        Log.CertificateRevoked(
            logger,
            record.SerialNumber,
            record.CertificationAuthorityName,
            reason,
            request.Account is null ? "the holder of the certificate's key" : "Account " + request.Account.Id);

        // The Audit Event follows the Certification Authority, not the database: the certificate is
        // revoked whether or not its mark could be written.
        audit.Write(AuditEvents.CertificateRevokedEvent(
            Envelope(request, record),
            record.SerialNumber,
            record.IssuerKeyIdentifier,
            record.CertificateThumbprint,
            record.OrderId,
            reason,
            revokedBy,
            record.AccountId));

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        bool authorizationsRevoked = controlledNames is null
            || await RevokeAuthorizationsAsync(record, controlledNames, now).ConfigureAwait(false);

        if (mark is Mark.Set && authorizationsRevoked)
        {
            return null;
        }

        return AcmeProblem.Internal(
            $"Certification Authority {record.CertificationAuthorityName} has revoked the certificate, but the ACME " +
            $"Server could not record the revocation in full. The certificate is revoked all the same. {AcmeProblem.CauseForAdministrators}")
            .LoggedAtItsSource();
    }

    /// <summary>
    /// The envelope of an Audit Event about the revocation the request asked for: the issuing
    /// Certification Authority and Certificate Template from the Issuance Record, and the Account that
    /// signed the request, empty when the certificate's own key signed it.
    /// </summary>
    private AuditEnvelope Envelope(VerifiedJws request, IssuanceRecord record) => new(
        correlation.Current,
        record.CertificationAuthorityName,
        record.CertificateTemplateName,
        record.CertificateTemplateOid,
        request.Account?.Thumbprint ?? string.Empty,
        request.Account?.Id ?? string.Empty);

    private static AcmeProblem AlreadyRevoked() => new()
    {
        Type = AcmeProblemTypes.AlreadyRevoked,
        Status = StatusCodes.Status400BadRequest,
        Detail = "This certificate has already been revoked.",
    };

    /// <summary>
    /// Marks the Issuance Record revoked, after the Certification Authority has revoked: a
    /// conditional update of its own, which exactly one of two requests for the same certificate
    /// wins. A failure is logged and answered; it does not undo what the Certification Authority did.
    /// </summary>
    private async Task<Mark> MarkAsync(IssuanceRecord record, RevocationReason reason, DateTime now)
    {
        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await records.TryMarkRevokedAsync(record, reason, now, CancellationToken.None).ConfigureAwait(false)
                ? Mark.Set
                : Mark.AlreadySet;
        }
        catch (Exception exception)
        {
            // The record and renewal information go on showing the certificate as not revoked. A
            // request sent again finds it unmarked and asks the Certification Authority again.
            Log.MarkNotWritten(logger, exception, record.SerialNumber, record.CertificationAuthorityName, reason);

            return Mark.Failed;
        }
    }

    /// <summary>
    /// A third party has proved control of the names, so the Account that ordered the certificate
    /// loses its valid Authorizations for them and must prove control again to get another. Each
    /// is saved on its own, after the record's mark: one that its owner changed meanwhile (say,
    /// deactivated) keeps that change, and costs neither the mark nor the others anything. Returns
    /// whether the database could be read and written; a failure is logged.
    /// </summary>
    private async Task<bool> RevokeAuthorizationsAsync(IssuanceRecord record, IReadOnlySet<Identifier> names, DateTime now)
    {
        List<string> revoked = [];

        try
        {
            foreach (Identifier identifier in names)
            {
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                IReadOnlyList<Authorization> valid = await authorizations
                    .FindValidAsync(record.AccountId, identifier, now, CancellationToken.None)
                    .ConfigureAwait(false);

                foreach (Authorization authorization in valid)
                {
                    authorization.Revoke();

                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    if (await authorizations.TrySaveAsync(CancellationToken.None).ConfigureAwait(false))
                    {
                        revoked.Add(authorization.Id);
                    }
                }
            }
        }
        catch (Exception exception)
        {
            Log.AuthorizationsNotRevoked(logger, exception, record.SerialNumber, record.AccountId);

            return false;
        }

        string revokedIds = string.Join(", ", revoked);
        Log.AuthorizationsRevoked(logger, record.AccountId, revokedIds);

        return true;
    }

    /// <summary>
    /// RFC 8555 §7.6: an Account that has proved control of every Identifier in the certificate
    /// is entitled to a certificate for them, and so to the removal of one. The names are read
    /// from the certificate rather than from its Order, which is gone long before the certificate
    /// expires; they were verified to be Identifiers, and at least one, before the Issuance Record
    /// was written (ADR 0014). That check is not relied on here: a certificate whose names cannot
    /// all be read, or that has none, is revocable by no Account on the strength of an
    /// Authorization, because "every name" of nothing is vacuously held by anyone.
    /// </summary>
    private async Task<IReadOnlySet<Identifier>?> ControlledNamesAsync(
        Account account,
        X509Certificate2 certificate,
        CancellationToken cancellationToken)
    {
        if (SubjectAlternativeNames.TryRead(certificate.Extensions, out IReadOnlySet<Identifier> identifiers) is not null
            || identifiers.Count is 0)
        {
            return null;
        }

        DateTime now = clock.GetUtcNow().UtcDateTime;

        foreach (Identifier identifier in identifiers)
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            if (await authorizations.FindReusableAsync(account.Id, identifier, now, cancellationToken).ConfigureAwait(false) is null)
            {
                return null;
            }
        }

        return identifiers;
    }

    private enum Mark
    {
        Set,
        AlreadySet,
        Failed,
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Revoking certificate {SerialNumber} at Certification Authority {CertificationAuthority} failed.")]
        public static partial void RevocationFailed(
            ILogger logger,
            Exception exception,
            string serialNumber,
            string certificationAuthority);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Revoking certificate {SerialNumber} at Certification Authority {CertificationAuthority} was not attempted: " +
                "every call this ACME Server allows in flight to it was busy for longer than it waits. The client was told to retry.")]
        public static partial void RevocationBusy(
            ILogger logger,
            string serialNumber,
            string certificationAuthority);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Revoked certificate {SerialNumber} at Certification Authority {CertificationAuthority} with reason {Reason} " +
                "for {Requester}. Relying parties learn of it at the next CRL publication.")]
        public static partial void CertificateRevoked(
            ILogger logger,
            string serialNumber,
            string certificationAuthority,
            RevocationReason reason,
            string requester);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Account {AccountId}, which ordered the revoked certificate, lost its valid Authorizations for the names in it " +
                "to a third party that proved control of them. Authorizations set to revoked: [{Authorizations}].")]
        public static partial void AuthorizationsRevoked(ILogger logger, string accountId, string authorizations);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Certificate {SerialNumber} was revoked at Certification Authority {CertificationAuthority} with reason {Reason}, " +
                "but its Issuance Record could not be marked revoked. The record and renewal information show it as not revoked " +
                "until a request sent again asks the Certification Authority again and marks it. The Audit Event was written.")]
        public static partial void MarkNotWritten(
            ILogger logger,
            Exception exception,
            string serialNumber,
            string certificationAuthority,
            RevocationReason reason);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Certificate {SerialNumber} was revoked at Certification Authority {CertificationAuthority} with reason {Reason} " +
                "by this request, but another request for it had marked its Issuance Record revoked first. The Certification " +
                "Authority was asked twice; the record keeps the other request's reason, and the client was told alreadyRevoked.")]
        public static partial void RevocationRaced(
            ILogger logger,
            string serialNumber,
            string certificationAuthority,
            RevocationReason reason);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Certificate {SerialNumber} was revoked for a third party that proved control of its names, but the valid " +
                "Authorizations of Account {AccountId}, which ordered it, could not be revoked. That Account can still order " +
                "certificates for those names without proving control again.")]
        public static partial void AuthorizationsNotRevoked(
            ILogger logger,
            Exception exception,
            string serialNumber,
            string accountId);
    }
}
