using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Revocation;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Records a decided <see cref="FinalizationOutcome"/>: the Diagnostic Log line, the save of the
/// Order, the Audit Event, written once the state it describes is settled and before the response
/// (ADR 0009), and the Admin signal. Shared by <see cref="OrderFinalization"/> and
/// <see cref="OrphanedSubmissionWorkUnit"/>, and the only place either writes an Audit Event or an
/// Admin signal for an outcome.
/// </summary>
/// <remarks>
/// <para>
/// A certificate the ACME Server itself rejects, because it does not match its Order or because
/// nothing accounts for it, is revoked here with <see cref="RejectedCertificateRevocation"/>, before
/// the Order's save, and its revocation audited: Audit Event 3000 whenever the ACME Server revoked a
/// certificate, whatever the cause.
/// </para>
/// <para>
/// An answer that tells the administrator something about the Certification Authority rather than
/// about this Order is counted for the Admin channel (ADR 0009): denials across Accounts
/// (<see cref="CertificationAuthorityDenialMonitor"/>), and answers a Servable template should never
/// produce (<see cref="CertificationAuthorityAnswerMonitor"/>). A denial is counted against the
/// client (<see cref="ClientFailureMonitor"/>) only when a client can have caused it.
/// </para>
/// <para>
/// The Issuance Record is not committed here: that is <see cref="OrderStore.TryRecordIssuanceAsync"/>,
/// whose result <see cref="FinalizationOutcome.Issued"/> carries. The finalization's lines are
/// written under its category, and the orphan sweep's under the sweep's.
/// </para>
/// </remarks>
/// <param name="orders">Saves the Order, on the context that loaded it.</param>
/// <param name="certificationAuthority">Revokes a certificate the ACME Server rejected.</param>
/// <param name="revocationOptions">Whether revocation is enabled (ADR 0004).</param>
/// <param name="clock">When an Order fails, and when a certificate nothing accounts for was found.</param>
/// <param name="audit">Where the Audit Events go.</param>
/// <param name="manualActions">Reports a certificate or request an administrator must act on (Admin Event 6016).</param>
/// <param name="denials">Counts denials across Accounts (Admin Event 6062).</param>
/// <param name="answers">Counts answers a Servable template should never produce (Admin Events 6064 to 6068).</param>
/// <param name="clientFailures">Counts the denials a client caused, and an issuance that ends them.</param>
/// <param name="correlation">The correlation ID every Audit Event carries.</param>
/// <param name="logger">The finalization's Diagnostic Log.</param>
/// <param name="sweepLogger">The orphan sweep's Diagnostic Log.</param>
public sealed partial class FinalizationOutcomeRecorder(
    OrderStore orders,
    ICertificationAuthorityClient certificationAuthority,
    IOptionsMonitor<RevocationOptions> revocationOptions,
    TimeProvider clock,
    IAuditSink audit,
    ManualCertificateActions manualActions,
    CertificationAuthorityDenialMonitor denials,
    CertificationAuthorityAnswerMonitor answers,
    ClientFailureMonitor clientFailures,
    CorrelationContext correlation,
    ILogger<OrderFinalization> logger,
    ILogger<OrphanedSubmissionWorkUnit> sweepLogger)
{
    private readonly RejectedCertificateRevocation _rejectedCertificates = new(certificationAuthority, revocationOptions, manualActions, logger);

    /// <summary>
    /// Records the outcome and returns what the client is told. The orphan sweep has no client and
    /// ignores it.
    /// </summary>
    /// <param name="outcome">What became of the submission.</param>
    /// <param name="cancellationToken">
    /// Honoured by the saves. A finalization passes <see cref="CancellationToken.None"/>: from the
    /// moment the intent is written, its work runs to completion regardless of the client.
    /// </param>
    public Task<OrderFinalizationResult> RecordAsync(FinalizationOutcome outcome, CancellationToken cancellationToken) =>
        outcome.RecordWithAsync(this, cancellationToken);

    /// <summary>
    /// Leaves an Order ready when no Certification Authority was reached at all: nothing was
    /// delivered, so no request can exist at any of them, the duplicate issuance that makes a failed
    /// submission final (ADR 0061) cannot happen, and the same finalize may be sent again once one is
    /// back. A client that places a new Order instead loses nothing, since its Authorizations are
    /// reused. A save lost to the orphan sweep leaves the Order failed as the sweep left it, and the
    /// client is not told it is still ready.
    /// </summary>
    internal async Task<OrderFinalizationResult> RecordUnreachedAsync(FinalizationOutcome.Unreached outcome, CancellationToken cancellationToken)
    {
        (Order order, IReadOnlyList<string> busy) = outcome;
        order.AbandonSubmission();

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        bool released = await orders.TrySaveAsync(cancellationToken).ConfigureAwait(false);

        if (!released)
        {
            Log.ReleaseLost(logger, order.Id, order.Status.ToWireName());

            return OrderFinalizationResult.Completed;
        }

        string cause = "No Certification Authority could be reached.";

        if (busy.Count > 0)
        {
            // The one place an administrator is told which: the client is not (ADR 0086).
            Log.CertificationAuthoritiesBusy(logger, order.Id, string.Join(", ", busy));
            cause = "The Certification Authorities that can issue this certificate are busy.";
        }

        return OrderFinalizationResult.Refused(
            AcmeProblem.Unavailable(
                $"{cause} {AcmeProblem.CauseForAdministrators} " +
                "The Order is still ready; send the same finalize request again.").LoggedAtItsSource());
    }

    /// <summary>
    /// Fails an Order no Certification Authority took. When every one refused the Enrollment
    /// Identity, that is a Certification Authority's denial (ADR 0039) and audited as one, with the
    /// HRESULT it answered as the disposition code: nothing was submitted, so there is no request
    /// identifier. When any could not be reached, it is the transport failure of ADR 0061, with
    /// the same detail for every cause (ADR 0086), and the refusals are in the Diagnostic Log.
    /// </summary>
    internal async Task<OrderFinalizationResult> RecordUnsubmittedAsync(FinalizationOutcome.Unsubmitted outcome, CancellationToken cancellationToken)
    {
        (Order order, Account account, CertificateSigningRequest request, IReadOnlySet<Identifier> identifiers, IReadOnlyList<string> failures, IReadOnlyList<string> refusals, int refusalCode) = outcome;

        if (failures.Count is 0)
        {
            string refused = string.Join("; ", refusals);
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            OrderFinalizationResult denied = await FailAsync(
                order,
                AcmeProblem.CertificationAuthorityDenied(
                    $"No Certification Authority would let this ACME Server request certificates. {AcmeProblem.CauseForAdministrators} " +
                    "Place a new Order once it is resolved."),
                cancellationToken).ConfigureAwait(false);

            audit.Write(AuditEvents.CertificationAuthorityDeniedEvent(
                Envelope(order, account),
                order.Id,
                identifiers,
                requestId: 0,
                request.Hash,
                refusalCode,
                refused));

            return denied;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await FailAsync(
            order,
            AcmeProblem.Internal(
                $"No Certification Authority took the request. {AcmeProblem.CauseForAdministrators} Place a new Order."),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Fails an Order the Certification Authority denied. A denial is counted for the Admin channel,
    /// as a refused Request Agent Signature when the ACME Server's own signature was the cause, and
    /// against the client only when a client can have caused it.
    /// </summary>
    internal async Task<OrderFinalizationResult> RecordDeniedAsync(FinalizationOutcome.Denied outcome, CancellationToken cancellationToken)
    {
        (Order order, Account account, CertificateSigningRequest request, IReadOnlySet<Identifier> identifiers, CertificateTemplate template, CertificateSubmissionResult result) = outcome;

        Log.RequestDenied(
            logger,
            order.CertificationAuthorityName!,
            result.RequestId,
            order.Id,
            result.DispositionMessage);

        string explanation = RequestAgentSignatureRefusal.Explain(result.LastStatus);

        if (explanation.Length > 0)
        {
            Log.RequestAgentSignatureRefused(logger, order.Id, account.Id, order.CertificationAuthorityName!, explanation.Trim());

            // The ACME Server signed, not the client: the template's or the Request Agent
            // Certificate's misconfiguration, never counted as a denial of the client.
            answers.Record(
                AdminEvents.RequestAgentSignatureRefused,
                order.CertificationAuthorityName!,
                template.Name,
                result.RequestId,
                result.LastStatus,
                result.DispositionMessage + explanation,
                order.Id);
        }
        else
        {
            denials.RecordDenial(
                order.CertificationAuthorityName!,
                template.Name,
                result.LastStatus,
                result.DispositionMessage,
                account.Id,
                order.Id);
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        OrderFinalizationResult denied = await FailAsync(
            order,
            AcmeProblem.CertificationAuthorityDenied(
                $"The Certification Authority denied the request: {result.DispositionMessage}" +
                (explanation.Length > 0 ? " Your PKI administrators find the reason in the ACME Server's Diagnostic Log." : string.Empty)),
            cancellationToken).ConfigureAwait(false);

        audit.Write(AuditEvents.CertificationAuthorityDeniedEvent(
            Envelope(order, account),
            order.Id,
            identifiers,
            result.RequestId,
            request.Hash,
            AuditEvents.DeniedDispositionCode,
            result.DispositionMessage));

        // A denial by the Certification Authority's policy is the client's to fix, or the
        // template's: as many in a row for the same Account and template as the deployment's
        // threshold says, once by default, are a condition (ADR 0009, ADR 0125).
        // A refused Request Agent Signature (6068) and a denial no client can cause (6062)
        // are the server's own conditions, never counted against the client.
        if (explanation.Length == 0
            && !CertificationAuthorityDenialMonitor.NeverClientCaused.Contains(result.LastStatus))
        {
            clientFailures.CertificationAuthorityDenied(
                account.Id,
                account.Thumbprint,
                order.CertificationAuthorityName!,
                template.Name,
                template.Oid,
                result.DispositionMessage,
                correlation.Current);
        }

        return denied;
    }

    /// <summary>
    /// Fails an Order whose request the Certification Authority held pending. The request stays
    /// pending there, where approving it would issue a certificate nothing accounts for.
    /// </summary>
    internal async Task<OrderFinalizationResult> RecordHeldPendingAsync(FinalizationOutcome.HeldPending outcome, CancellationToken cancellationToken)
    {
        (Order order, Account account, CertificateSigningRequest request, IReadOnlySet<Identifier> identifiers, CertificateTemplate template, CertificateSubmissionResult result) = outcome;

        Log.RequestPending(
            logger,
            order.CertificationAuthorityName!,
            result.RequestId,
            order.Id,
            result.DispositionMessage);

        answers.Record(
            AdminEvents.CertificationAuthorityHeldRequestPending,
            order.CertificationAuthorityName!,
            template.Name,
            result.RequestId,
            result.LastStatus,
            result.DispositionMessage,
            order.Id);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        OrderFinalizationResult pending = await FailAsync(
            order,
            AcmeProblem.Internal(
                "The Certification Authority held the request instead of issuing a certificate, which this ACME Server " +
                $"does not support. {AcmeProblem.CauseForAdministrators} Place a new Order."),
            cancellationToken).ConfigureAwait(false);

        // The request stays pending at the Certification Authority, where approving it would
        // issue a certificate nothing accounts for: the audit trail says which one to deny.
        audit.Write(AuditEvents.RequestHeldPendingEvent(
            Envelope(order, account),
            order.Id,
            identifiers,
            result.RequestId,
            request.Hash,
            result.DispositionMessage));

        return pending;
    }

    /// <summary>Fails an Order whose request the Certification Authority failed.</summary>
    internal async Task<OrderFinalizationResult> RecordFailedAsync(FinalizationOutcome.Failed outcome, CancellationToken cancellationToken)
    {
        (Order order, CertificateTemplate template, CertificateSubmissionResult result) = outcome;

        string failure = RequestAgentSignatureRefusal.Explain(result.LastStatus);
        Log.RequestFailed(
            logger,
            order.CertificationAuthorityName!,
            result.RequestId,
            order.Id,
            result.DispositionMessage + failure);

        answers.Record(
            failure.Length > 0 ? AdminEvents.RequestAgentSignatureRefused : AdminEvents.CertificationAuthorityFailedRequest,
            order.CertificationAuthorityName!,
            template.Name,
            result.RequestId,
            result.LastStatus,
            result.DispositionMessage + failure,
            order.Id);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await FailAsync(
            order,
            AcmeProblem.Internal(
                $"The Certification Authority failed the request. {AcmeProblem.CauseForAdministrators} Place a new Order."),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Fails an Order whose certificate the Certification Authority returned and nothing could read.
    /// It exists there and is reported for an administrator to look at by hand.
    /// </summary>
    internal async Task<OrderFinalizationResult> RecordUnreadableAsync(FinalizationOutcome.Unreadable outcome, CancellationToken cancellationToken)
    {
        (Order order, CertificateTemplate template, CertificateSubmissionResult result, string configurationString, Exception exception) = outcome;

        Log.CertificateUnreadable(
            logger,
            exception,
            order.CertificationAuthorityName!,
            result.RequestId,
            order.Id);

        answers.Record(
            AdminEvents.CertificationAuthorityCertificateUnreadable,
            order.CertificationAuthorityName!,
            template.Name,
            result.RequestId,
            exception.HResult,
            exception.Message,
            order.Id);

        manualActions.Report(new ManualCertificateAction(
            order.CertificationAuthorityName!,
            SerialNumber: null,
            result.RequestId,
            order.Id,
            ManualCertificateActionCause.CertificateUnreadable,
            RevocationOutcome: null,
            configurationString));

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await FailAsync(
            order,
            AcmeProblem.Internal(
                $"The certificate the Certification Authority returned could not be read. {AcmeProblem.CauseForAdministrators} " +
                "Place a new Order."),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Revokes a certificate that does not match its Order, fails the Order, and audits both:
    /// Audit Event 2001 for the mismatch, and 3000 when the certificate was revoked.
    /// </summary>
    internal async Task<OrderFinalizationResult> RecordMismatchAsync(FinalizationOutcome.Mismatch outcome, CancellationToken cancellationToken)
    {
        (Order order, Account account, CertificateSigningRequest request, IReadOnlySet<Identifier> identifiers, string configurationString, CertificateSubmissionResult result, IssuedCertificate issued, string mismatch) = outcome;

        // ADR 0014: a valid certificate with the wrong names is worse than a failed Order,
        // and it exists at the CA whether or not it is handed over.
        Log.CertificateMismatch(
            logger,
            order.CertificationAuthorityName!,
            issued.SerialNumber,
            result.RequestId,
            order.Id,
            mismatch);

        // Revoked at the CA deliberately without a place in CertificationAuthorityCallLimit (ADR 0061).
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        (string revocation, string revocationFailureReason) = await _rejectedCertificates.RevokeAsync(
            order,
            configurationString,
            issued,
            result.RequestId,
            ManualCertificateActionCause.CertificateDoesNotMatchOrder).ConfigureAwait(false);

        // The same answer for every outcome (ADR 0039): which of them it was, and whether
        // revocation is even enabled, is for the administrator in Audit Event 2001 and the
        // Diagnostic Log, and a client that was told would learn what its probing is worth.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        OrderFinalizationResult rejected = await FailAsync(
            order,
            AcmeProblem.CertificationAuthorityDenied(OrderFinalization.CertificationAuthorityDeniedDetail),
            cancellationToken).ConfigureAwait(false);

        audit.Write(AuditEvents.IssuedCertificateVerificationFailedEvent(
            Envelope(order, account),
            order.Id,
            identifiers,
            issued.SerialNumber,
            issued.IssuerKeyIdentifier,
            result.RequestId,
            request.Hash,
            mismatch,
            revocation,
            revocationFailureReason));

        // 2001 describes the mismatch; 3000 says the ACME Server revoked a certificate, whatever
        // the cause, so that whoever counts revocations by 3000 misses none. The same
        // Correlation and Order let a collector join the two.
        if (revocation == RejectedCertificateRevocation.RevokedOutcome)
        {
            WriteRevoked(order, account, issued);
        }

        return rejected;
    }

    /// <summary>
    /// Records a certificate that matches its Order by what became of its Issuance Record: issued
    /// and audited when it was committed; revoked when another writer had settled the Order first,
    /// or when it could not be recorded, which also fails the Order.
    /// </summary>
    internal async Task<OrderFinalizationResult> RecordIssuedAsync(FinalizationOutcome.Issued outcome, CancellationToken cancellationToken)
    {
        (Order order, Account account, CertificateSigningRequest request, IReadOnlySet<Identifier> identifiers, CertificateTemplate template, string configurationString, CertificateSubmissionResult result, IssuedCertificate issued, IssuanceRecord record, IssuanceRecordCommit commit, string validation, RequestOrigin origin) = outcome;

        if (commit is IssuanceRecordCommit.NotRecorded)
        {
            // The certificate exists at the Certification Authority, and nothing would account
            // for it, so it is handled like one issued after its Order was given up (ADR 0014,
            // ADR 0061).
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await RevokeUnaccountedAsync(
                order,
                account,
                request,
                identifiers,
                configurationString,
                issued,
                result.RequestId,
                ManualCertificateActionCause.IssuanceRecordNotSaved).ConfigureAwait(false);

            // Whatever became of the revocation, the client is told only that the certificate
            // could not be recorded (ADR 0039). Should this save fail as well, the exception is
            // answered as any other, the Audit Event is written, and the orphan sweep fails the
            // Order later.
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await FailAsync(
                order,
                AcmeProblem.Internal(
                    $"The ACME Server could not record the certificate it was issued. {AcmeProblem.CauseForAdministrators} " +
                    "Place a new Order."),
                cancellationToken).ConfigureAwait(false);
        }

        if (commit is not IssuanceRecordCommit.Recorded(var predecessor))
        {
            // The Order was settled while the submission was in flight — taken for lost and
            // failed, because the Certification Authority took longer than one ever should. The
            // client has been told to place a new Order; a certificate nothing accounts for must
            // not stay valid.
            Log.IssuedAfterLost(
                logger,
                order.CertificationAuthorityName!,
                issued.SerialNumber,
                result.RequestId,
                order.Id);

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await RevokeUnaccountedAsync(
                order,
                account,
                request,
                identifiers,
                configurationString,
                issued,
                result.RequestId,
                ManualCertificateActionCause.IssuedAfterOrderFailed).ConfigureAwait(false);

            return OrderFinalizationResult.Completed;
        }

        // Stryker disable once String: an Order has at least one Identifier, so the fallback is never used.
        string described = Identifier.Describe(identifiers, "no identifier");
        Log.CertificateIssued(
            logger,
            issued.SerialNumber,
            result.RequestId,
            order.CertificationAuthorityName!,
            order.Id,
            account.Id,
            described);

        audit.Write(AuditEvents.CertificateIssuedEvent(
            Envelope(order, account),
            order.Id,
            identifiers,
            issued.SerialNumber,
            issued.IssuerKeyIdentifier,
            issued.Thumbprint,
            result.RequestId,
            record.TemplateRevision,
            request.Hash,
            issued.NotAfterUtc,
            origin.SourceAddress,
            origin.UserAgent,
            origin.ProxyAddress,
            template.RequestAgentSignature.Signer?.Thumbprint,
            predecessor?.SerialNumber,
            predecessor?.IssuerKeyIdentifier,
            validation));

        clientFailures.CertificateIssued(account.Id, template.Oid, correlation.Current);

        // The certificate shows the template no longer pends every request and the Request Agent
        // Signature is accepted again: 6064 and 6068 clear at once (ADR 0009).
        answers.Issued(order.CertificationAuthorityName!, template.Name);

        return OrderFinalizationResult.Completed;
    }

    /// <summary>
    /// Fails an Order whose submission never completed, with everything an operator needs to find
    /// the stray request by hand: the Certification Authority, the time window, and the CSR hash.
    /// A save lost to another node writes nothing more, since that node wrote the Audit Event.
    /// </summary>
    internal async Task<OrderFinalizationResult> RecordOrphanedAsync(FinalizationOutcome.Orphaned outcome, CancellationToken cancellationToken)
    {
        (Order order, DateTime now) = outcome;

        // Both names are set: the intent names the Certification Authority it was written for,
        // and a template is chosen before the intent is written.
        Log.SubmissionOrphaned(
            sweepLogger,
            order.Id,
            order.CertificationAuthorityName!,
            order.SubmittedAtUtc,
            order.CsrHash);

        order.Fail(new OrderError(
            AcmeProblemTypes.ServerInternal,
            "The ACME Server lost track of this Order's submission to the Certification Authority. Place a new Order."), now);

        // A lost race means another node failed it first, which is the same outcome — and
        // that node wrote the Audit Event, so this one does not.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        if (!await orders.TrySaveAsync(cancellationToken).ConfigureAwait(false))
        {
            return OrderFinalizationResult.Completed;
        }

        // A processing Order has its intent — hash and time — and at least one Authorization,
        // whose Account the store loaded with it.
        audit.Write(AuditEvents.SubmissionOrphanedEvent(
            FinalizationAuditEnvelope.Of(correlation, order, order.Authorizations[0].Account),
            order.Id,
            order.Identifiers,
            order.CsrHash!,
            serialNumber: null,
            order.SubmittedAtUtc!.Value,
            now));

        manualActions.Report(new ManualCertificateAction(
            order.CertificationAuthorityName!,
            SerialNumber: null,
            RequestId: null,
            order.Id,
            ManualCertificateActionCause.SubmissionOrphaned,
            RevocationOutcome: null,
            ConfigurationString: null));

        return OrderFinalizationResult.Completed;
    }

    /// <summary>
    /// Revokes a certificate the Certification Authority issued and nothing accounts for, unless
    /// revocation is disabled, and audits what became of it. Revoked, it is a revocation like any
    /// other. Not revoked, it is a certificate with no Issuance Record: the orphan ADR 0061
    /// describes, which only an operator can end.
    /// </summary>
    private async Task RevokeUnaccountedAsync(
        Order order,
        Account account,
        CertificateSigningRequest request,
        IReadOnlySet<Identifier> identifiers,
        string configurationString,
        IssuedCertificate issued,
        int requestId,
        ManualCertificateActionCause cause)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        (string revocation, _) = await _rejectedCertificates.RevokeAsync(order, configurationString, issued, requestId, cause).ConfigureAwait(false);

        if (revocation == RejectedCertificateRevocation.RevokedOutcome)
        {
            WriteRevoked(order, account, issued);

            return;
        }

        audit.Write(AuditEvents.SubmissionOrphanedEvent(
            FinalizationAuditEnvelope.Of(correlation, order, account),
            order.Id,
            identifiers,
            request.Hash,
            issued.SerialNumber,
            order.SubmittedAtUtc!.Value,
            clock.GetUtcNow().UtcDateTime));
    }

    /// <summary>
    /// Audit Event 3000 for a certificate the ACME Server itself revoked, whatever the cause, so that
    /// whoever counts revocations by 3000 misses none. No Account asked for it: the envelope's Account
    /// fields stay empty, and the Order's Account is named as the one the certificate was issued to.
    /// </summary>
    private void WriteRevoked(Order order, Account account, IssuedCertificate issued) =>
        audit.Write(AuditEvents.CertificateRevokedEvent(
            FinalizationAuditEnvelope.Of(correlation, order),
            issued.SerialNumber,
            issued.IssuerKeyIdentifier,
            issued.Thumbprint,
            order.Id,
            RevocationReason.Unspecified,
            RejectedCertificateRevocation.RevokedByAcmeServer,
            account.Id));

    /// <summary>
    /// Fails the Order with the problem the client is told, as stored: the Order's row holds what
    /// a later poll must repeat. A save lost to the orphan sweep changes nothing; the Order is
    /// invalid either way.
    /// </summary>
    /// <param name="order">The Order to fail.</param>
    /// <param name="problem">
    /// The problem the client is told, built by <see cref="AcmeProblem.Internal"/> or
    /// <see cref="AcmeProblem.CertificationAuthorityDenied"/>; its detail is answered as the Order stores it.
    /// </param>
    /// <param name="cancellationToken">Honoured by the save.</param>
    private async Task<OrderFinalizationResult> FailAsync(Order order, AcmeProblem problem, CancellationToken cancellationToken)
    {
        order.Fail(new OrderError(problem.Type, problem.Detail), clock.GetUtcNow().UtcDateTime);
        AcmeProblem refused = (problem with { Detail = order.Error!.Detail }).LoggedAtItsSource();
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await orders.TrySaveAsync(cancellationToken).ConfigureAwait(false);

        return OrderFinalizationResult.Refused(refused);
    }

    /// <summary>The envelope of an event the Account caused: see <see cref="FinalizationAuditEnvelope"/>.</summary>
    private AuditEnvelope Envelope(Order order, Account account) => FinalizationAuditEnvelope.Of(correlation, order, account);

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Order {OrderId} reached no Certification Authority, but was not made ready again: another writer, normally " +
                "the orphan sweep, changed it first, and it is now {OrderStatus}. The client sees the Order as it is stored.")]
        public static partial void ReleaseLost(
            ILogger logger,
            string orderId,
            string orderStatus);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Order {OrderId} was not submitted: Certification Authorities {CertificationAuthorities} each had every call " +
                "this ACME Server allows in flight busy for longer than it waits, and no other Certification Authority publishing " +
                "the Certificate Template took it. The Order is ready again and the client was told to retry. They answered " +
                "everything they were asked, so they are not marked unreachable.")]
        public static partial void CertificationAuthoritiesBusy(
            ILogger logger,
            string orderId,
            string certificationAuthorities);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Certification Authority {CertificationAuthority} denied request {RequestId} for Order {OrderId}: {DispositionMessage}")]
        public static partial void RequestDenied(
            ILogger logger,
            string certificationAuthority,
            int requestId,
            string orderId,
            string dispositionMessage);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Finalizing Order {OrderId} of Account {AccountId} was denied by Certification Authority {CertificationAuthority} " +
                "over the signature on the submission, and the client was told only to ask its PKI administrators to read this log. {Explanation}")]
        public static partial void RequestAgentSignatureRefused(
            ILogger logger,
            string orderId,
            string accountId,
            string certificationAuthority,
            string explanation);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Certification Authority {CertificationAuthority} failed request {RequestId} for Order {OrderId}: {DispositionMessage}")]
        public static partial void RequestFailed(
            ILogger logger,
            string certificationAuthority,
            int requestId,
            string orderId,
            string dispositionMessage);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "The certificate Certification Authority {CertificationAuthority} returned for request {RequestId} " +
                "(Order {OrderId}) could not be read. It exists there and must be looked at by hand.")]
        public static partial void CertificateUnreadable(
            ILogger logger,
            Exception exception,
            string certificationAuthority,
            int requestId,
            string orderId);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Certification Authority {CertificationAuthority} issued certificate {SerialNumber} (request {RequestId}) " +
                "for Order {OrderId} that does not match what was ordered: {Mismatch}. Revoking it is attempted unless revocation is disabled. " +
                "This is a configuration fault at the Certification Authority.")]
        public static partial void CertificateMismatch(
            ILogger logger,
            string certificationAuthority,
            string serialNumber,
            int requestId,
            string orderId,
            string mismatch);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Certification Authority {CertificationAuthority} issued certificate {SerialNumber} (request {RequestId}) " +
                "for Order {OrderId} after the Order had been failed as lost. Revoking it is attempted unless revocation is disabled.")]
        public static partial void IssuedAfterLost(
            ILogger logger,
            string certificationAuthority,
            string serialNumber,
            int requestId,
            string orderId);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Issued certificate {SerialNumber} (request {RequestId}) from Certification Authority {CertificationAuthority} " +
                "for Order {OrderId} of Account {AccountId}, covering {Identifiers}.")]
        public static partial void CertificateIssued(
            ILogger logger,
            string serialNumber,
            int requestId,
            string certificationAuthority,
            string orderId,
            string accountId,
            string identifiers);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Certification Authority {CertificationAuthority} held request {RequestId} for Order {OrderId} for manager approval, " +
                "which a Servable Certificate Template should not produce: {DispositionMessage}. It remains pending there.")]
        public static partial void RequestPending(
            ILogger logger,
            string certificationAuthority,
            int requestId,
            string orderId,
            string dispositionMessage);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Order {OrderId} was submitted to Certification Authority {CertificationAuthority} at {SubmittedAtUtc} " +
                "with CSR hash {CsrHash} and never completed. A request with that hash may exist at the Certification " +
                "Authority with no Issuance Record; it must be found and revoked by hand.")]
        public static partial void SubmissionOrphaned(
            ILogger logger,
            string orderId,
            string certificationAuthority,
            DateTime? submittedAtUtc,
            string? csrHash);
    }
}
