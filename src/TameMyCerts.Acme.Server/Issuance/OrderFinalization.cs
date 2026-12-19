using System.Globalization;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Retention;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Finalizes a ready Order: checks the CSR against the Order, chooses the Certificate Template and
/// the Certification Authority, records the intent to submit, submits under the Enrollment
/// Identity, verifies what came back (ADR 0014), and writes the Issuance Record together with the
/// Order going valid.
/// </summary>
/// <remarks>
/// <para>
/// The Certificate Template is the Profile the Order named, or, when it named none, the one its
/// CSR is matched to by key and requested extended key usage (ADR 0050). The Certification
/// Authority is chosen among those on which the template is Servable, reachable ones first; a
/// submission that cannot reach one goes on to the next. When none could be reached at all, the
/// Order is left ready and the client is told to send the same finalize again (ADR 0061); when
/// any answered or failed otherwise, the Order fails. A Certification Authority that answers settles the Order
/// whatever it says: a denial fails it at once (ADR 0061), since a second Certification Authority
/// with the same template would say the same. The one exception is a Certification Authority that
/// refuses the Enrollment Identity itself: that is its own permission, so the next one is tried
/// (ADR 0061).
/// </para>
/// <para>
/// Submission happens inline, in the request. A Pending Request is never expected (ADR 0011), so
/// the processing state lasts a round trip to the Certification Authority, and no client has to
/// poll for long. There is no resubmission once a Certification Authority has answered, and the
/// client recovers by placing a new Order.
/// </para>
/// <para>
/// From the moment the intent is written, the work runs to completion regardless of the client:
/// a client that disconnects mid-submission must not leave a certificate at the Certification
/// Authority that nothing recorded. The intent names the Certification Authority it is for, and is
/// rewritten before each further one is tried, so that a submission the process dies in the middle
/// of can be found where it went. When that rewrite is lost, because the orphan sweep failed the
/// Order in the meantime, no further one is tried, and the Order stays as the sweep left it.
/// </para>
/// <para>
/// Every change to certificate trust here is an Audit Event (ADR 0009), written once the state
/// it describes is settled and before the response: issuance, a denial by the Certification
/// Authority, a certificate that failed verification and was revoked, and a certificate that
/// arrived after the Order had been failed as lost, or whose Issuance Record could not be saved,
/// and was revoked for it. This class decides the <see cref="FinalizationOutcome"/>;
/// <see cref="FinalizationOutcomeRecorder"/> records it: the Diagnostic Log line, the save, the
/// Audit Event and the Admin signal. What the submission tells the Certification Authority about
/// the client is <see cref="SubmissionDescription"/>'s, and the Request Agent Signature with what
/// a failure to sign sets off is <see cref="RequestAgentSignature"/>'s.
/// </para>
/// </remarks>
public sealed partial class OrderFinalization(
    OrderStore orders,
    SubmissionDescription submissions,
    ProfileCatalog profiles,
    CertificationAuthorityChoice choice,
    CertificationAuthorityReachabilityMonitor reachability,
    ICertificationAuthorityClient certificationAuthority,
    CertificationAuthorityCallLimit callLimit,
    RequestAgentSignature signature,
    IOptionsMonitor<RetentionOptions> retentionOptions,
    TimeProvider clock,
    FinalizationOutcomeRecorder outcomes,
    ILogger<OrderFinalization> logger)
{
    /// <summary>
    /// What a client is told when a certificate fails verification against its Order, whatever became of
    /// the revocation: nothing about the mismatch and nothing about revocation (ADR 0039).
    /// </summary>
    public const string CertificationAuthorityDeniedDetail = "The Certification Authority denied the request.";

    /// <summary>
    /// What the revocation of a certificate the ACME Server itself rejected reports when revocation is
    /// disabled (ADR 0004): nothing was attempted, the certificate stays valid, and the administrator
    /// revokes it with the Certification Authority's own tools.
    /// </summary>
    public const string RequiresManualRevocationOutcome = RejectedCertificateRevocation.RequiresManualRevocationOutcome;

    /// <summary>
    /// How many of the names a CSR has that the Order is not for, and of the Order's names it leaves
    /// out, a <c>badCSR</c> detail names; the rest are counted.
    /// </summary>
    private const int MaximumNamesDescribed = 5;

    private readonly CertificationAuthoritySubmission _submission = new(orders, reachability, certificationAuthority, callLimit, clock, logger);

    /// <summary>
    /// Finalizes the Order with the CSR the client sent, or says why it cannot be, in the words
    /// the client is told.
    /// </summary>
    /// <param name="order">The Order, which the endpoint has checked belongs to <paramref name="account"/>.</param>
    /// <param name="account">The Account that asked, as the request was verified: who every Audit Event names.</param>
    /// <param name="accountKey">The Account's key, which the CSR must not be for.</param>
    /// <param name="request">The CSR from the finalize request, already parsed.</param>
    /// <param name="origin">Where the request came from, for the issuance Audit Event.</param>
    /// <param name="cancellationToken">
    /// Honoured only until the intent to submit is written; from then on the work runs to completion.
    /// </param>
    public async Task<OrderFinalizationResult> FinalizeAsync(
        Order order,
        Account account,
        AccountKey accountKey,
        CertificateSigningRequest request,
        RequestOrigin origin,
        CancellationToken cancellationToken)
    {
        DateTime now = clock.GetUtcNow().UtcDateTime;
        OrderStatus status = order.StatusAt(now);

        if (status is not OrderStatus.Ready)
        {
            return OrderFinalizationResult.Refused(new AcmeProblem
            {
                Type = AcmeProblemTypes.OrderNotReady,
                Status = StatusCodes.Status403Forbidden,
                Detail = $"The Order is {status.ToWireName()}; only a ready Order can be finalized. " +
                    (status is OrderStatus.Pending
                        ? "Complete a Challenge of every Authorization first."
                        : "Poll the Order for its outcome, or place a new one."),
            });
        }

        // Object identifiers only, never their values: what the lab reads to learn which attributes
        // real clients send (#1234).
        Log.CsrRequestAttributes(
            logger,
            order.Id,
            account.Id,
            request.Hash,
            request.RequestAttributes.Count == 0 ? "none" : string.Join(",", request.RequestAttributes));

        IReadOnlySet<Identifier> identifiers = order.Identifiers;

        if (!request.Identifiers.SetEquals(identifiers))
        {
            // Every name is for the administrator; the client is told a bounded part of the
            // difference, since a CSR may carry as many names as fit in the request.
            string requested = Identifier.Describe(request.Identifiers, "no identifier");
            // Stryker disable once String: an Order always has at least one Identifier
            string ordered = Identifier.Describe(identifiers, "no identifier");
            Log.NamesDifferFromTheOrder(logger, requested, ordered, account.Id, order.Id);

            return OrderFinalizationResult.Refused(new AcmeProblem
            {
                Type = AcmeProblemTypes.BadCsr,
                Status = StatusCodes.Status400BadRequest,
                Detail = DescribeDifference(
                    [.. request.IdentifiersInOrder.Where(identifier => !identifiers.Contains(identifier))],
                    [.. order.AuthorizationsInOrder
                        .Select(authorization => authorization.Identifier)
                        .Where(identifier => !request.Identifiers.Contains(identifier))]),
            });
        }

        // A certificate for the Account key would let the key that signs requests also present
        // itself as a server. Boulder refuses it in these words, and so do we.
        if (request.IsFor(accountKey.ExportSubjectPublicKeyInfo()))
        {
            return OrderFinalizationResult.Refused(AcmeProblem.Malformed(
                "certificate public key must be different than account key"));
        }

        // One view for the finalization, so that the Certification Authorities a submission may go
        // to are those on which the template chosen in that view is Servable.
        DiscoveryView view = profiles.Current;

        (CertificateTemplate? template, AcmeProblem? refusal) = ChooseTemplate(view, order, account, request);

        if (refusal is not null)
        {
            return OrderFinalizationResult.Refused(refusal);
        }

        // Signed once, before any Certification Authority is chosen or tried: the signature is the
        // same whichever takes it, and a signer that has gone is this host's fault, not a
        // Certification Authority's (ADR 0042).
        byte[]? signed = null;

        if (template!.RequestAgentSignature.Signer is RequestAgentCertificate signer
            && !signature.TrySign(order, signer.Thumbprint, request, out signed))
        {
            return OrderFinalizationResult.Refused(
                AcmeProblem.Unavailable(
                    $"This ACME Server could not prepare the request for the Certification Authority. {AcmeProblem.CauseForAdministrators} " +
                    "The Order is still ready; send the same finalize request again.").LoggedAtItsSource());
        }

        IReadOnlyList<string> publishers = choice.Order(view.PublishersOf(template.Oid));

        // What the Certification Authority is told about the client is settled before the intent is
        // written: the one database read it needs failing must leave nothing behind (ADR 0087).
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        (IReadOnlyList<RequestAttributeEntry> attributes, string validation) =
            await submissions.DescribeAsync(order, account, origin, cancellationToken).ConfigureAwait(false);

        // The intent goes to the database before anything reaches the Certification Authority.
        // Should the process die from here on, this row is the only evidence that a request may
        // exist at the CA with nobody to collect it (ADR 0019).
        order.BeginSubmission(request.Hash, publishers[0], now);

        // The Order was found ready, and the Account valid, from what was read; the save holds only
        // if none of the Order, its Authorizations and the Account has changed since (RFC 8555
        // §7.4), or another request's deactivation or revocation would be outrun by the submission.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        bool intentSaved = await orders.TrySaveIntentAsync(order, account, cancellationToken).ConfigureAwait(false);

        if (!intentSaved)
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await AfterLostIntentAsync(order, account, accountKey, request, origin, cancellationToken).ConfigureAwait(false);
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await SubmitAsync(order, account, request, signed, identifiers, template, publishers, attributes, validation, origin).ConfigureAwait(false);
    }

    /// <summary>
    /// Answers a finalization whose intent was not saved, because another writer changed the Order,
    /// one of its Authorizations or the Account after they were read. Everything read is reloaded
    /// to what that writer made it, and nothing was submitted. An Account no longer valid is told
    /// so, as any request it signs is. An Order still ready is finalized afresh from what is stored
    /// now, since the change was one that does not stop it, the Account's key or contacts, say.
    /// Any other Order is whatever the writer made it: one another finalization took, or one an
    /// Authorization deactivated or revoked made invalid, and the client sees that.
    /// </summary>
    private async Task<OrderFinalizationResult> AfterLostIntentAsync(
        Order order,
        Account account,
        AccountKey accountKey,
        CertificateSigningRequest request,
        RequestOrigin origin,
        CancellationToken cancellationToken)
    {
        if (account.Status is not AccountStatus.Valid)
        {
            return OrderFinalizationResult.Refused(
                AcmeProblem.Unauthorized($"The Account is {account.Status.ToWireName()}."));
        }

        if (order.StatusAt(clock.GetUtcNow().UtcDateTime) is OrderStatus.Ready)
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await FinalizeAsync(order, account, accountKey, request, origin, cancellationToken).ConfigureAwait(false);
        }

        return OrderFinalizationResult.Completed;
    }

    /// <summary>
    /// Settles the Order's Certificate Template: the Profile it named, which must still be
    /// Servable, or the one its CSR is matched to. Returns the template chosen, with the Order's
    /// template set, or the problem that refuses the CSR. A named Profile is found by the OID the Order kept (ADR 0063).
    /// An Order that named none is matched afresh on every finalize, a retry after no Certification
    /// Authority was reached included: the CSR may differ, and so may the Servable templates.
    /// </summary>
    private (CertificateTemplate? Template, AcmeProblem? Refusal) ChooseTemplate(DiscoveryView view, Order order, Account account, CertificateSigningRequest request)
    {
        IReadOnlyList<CertificateTemplate> candidates;

        if (order.ProfileNamed)
        {
            ProfileResolution profile = view.ResolveOid(order.CertificateTemplateOid!);

            if (!profile.IsKnown)
            {
                Log.ProfileVanished(logger, order.CertificateTemplateName!, account.Id, order.Id);

                return (null, ProfileProblems.Unknown(order.CertificateTemplateName!));
            }

            if (!profile.IsServable)
            {
                // Told no more than that the Profile is gone (ADR 0086); the defect is for the
                // administrator, here and in the Readiness Report.
                string defect = ProfileProblems.Describe(profile.Defect!.Value, profile.Template.Name, profile.Template.Key.StatedAlgorithm);
                Log.ProfileStoppedBeingServable(
                    logger,
                    profile.Template.Name,
                    defect,
                    account.Id,
                    order.Id);

                return (null, ProfileProblems.NoLongerOffered(order.CertificateTemplateName!));
            }

            candidates = [profile.Template];
        }
        else
        {
            // Never empty here: a finalization while nothing is Servable is refused at the endpoint
            // before this is reached (ADR 0055).
            candidates = view.ServableTemplates;
        }

        CertificateTemplateSelectionResult selection = CertificateTemplateSelection.Select(candidates, request, profileNamed: order.ProfileNamed);

        switch (selection.Outcome)
        {
            case CertificateTemplateSelectionOutcome.Selected:
                // A named Profile keeps the name it was placed under, which the order object has
                // reported since; only an Order that named none is given one now, replacing any
                // chosen by an earlier finalize.
                if (!order.ProfileNamed)
                {
                    order.CertificateTemplateName = selection.Template!.Name;
                    order.CertificateTemplateOid = selection.Template.Oid;
                }

                return (selection.Template!, null);

            case CertificateTemplateSelectionOutcome.Ambiguous:
                return (null, new AcmeProblem
                {
                    Type = AcmeProblemTypes.AmbiguousProfile,
                    Status = StatusCodes.Status400BadRequest,
                    Detail = selection.Detail,
                });

            default:
                return (null, new AcmeProblem
                {
                    Type = AcmeProblemTypes.BadCsr,
                    Status = StatusCodes.Status400BadRequest,
                    Detail = selection.Detail,
                });
        }
    }

    /// <summary>
    /// Submits the Order and decides its outcome from what the Certification Authorities answered,
    /// which <see cref="FinalizationOutcomeRecorder"/> records.
    /// </summary>
    private async Task<OrderFinalizationResult> SubmitAsync(
        Order order,
        Account account,
        CertificateSigningRequest request,
        byte[]? signed,
        IReadOnlySet<Identifier> identifiers,
        CertificateTemplate template,
        IReadOnlyList<string> publishers,
        IReadOnlyList<RequestAttributeEntry> attributes,
        string validation,
        RequestOrigin origin)
    {
        // The publishers are tried in turn until one answers; what that answer was is settled here.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        CertificationAuthoritySubmissionOutcome outcome = await _submission
            .SubmitAsync(order, request, signed, template, publishers, attributes)
            .ConfigureAwait(false);

        switch (outcome)
        {
            case CertificationAuthoritySubmissionOutcome.StoppedAfterLostIntent:
                return OrderFinalizationResult.Completed;

            case CertificationAuthoritySubmissionOutcome.OutcomeUnknown:
                // The request may be at the Certification Authority the intent names, and nobody
                // will collect it: recorded as the orphan sweep would record it, at once.
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                return await outcomes.RecordAsync(new FinalizationOutcome.Orphaned(order, clock.GetUtcNow().UtcDateTime), CancellationToken.None).ConfigureAwait(false);

            case CertificationAuthoritySubmissionOutcome.AllUnreached(var busy):
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                return await outcomes.RecordAsync(new FinalizationOutcome.Unreached(order, busy), CancellationToken.None).ConfigureAwait(false);

            case CertificationAuthoritySubmissionOutcome.Refused(var failures, var refusals, var refusalCode):
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                return await outcomes.RecordAsync(new FinalizationOutcome.Unsubmitted(order, account, request, identifiers, failures, refusals, refusalCode), CancellationToken.None)
                    .ConfigureAwait(false);
        }

        (CertificateSubmissionResult result, string configurationString) = (CertificationAuthoritySubmissionOutcome.Submitted)outcome;
        FinalizationOutcome answered;

        switch (result.Disposition)
        {
            case SubmissionDisposition.Denied:
                answered = new FinalizationOutcome.Denied(order, account, request, identifiers, template, result);
                break;

            case SubmissionDisposition.Pending:
                answered = new FinalizationOutcome.HeldPending(order, account, request, identifiers, template, result);
                break;

            case SubmissionDisposition.Failed:
                answered = new FinalizationOutcome.Failed(order, template, result);
                break;

            default:
                IssuedCertificate issued;

                try
                {
                    issued = IssuedCertificate.Load(result.Certificate!, result.Chain!);
                }
                catch (Exception exception)
                {
                    answered = new FinalizationOutcome.Unreadable(order, template, result, configurationString, exception);
                    break;
                }

                using (issued)
                {
                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    return await DeliverAsync(order, account, request, identifiers, template, configurationString, result, issued, validation, origin)
                        .ConfigureAwait(false);
                }
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await outcomes.RecordAsync(answered, CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>
    /// Verifies the certificate against the Order, commits its Issuance Record when it matches, and
    /// has the outcome recorded while the certificate is still held.
    /// </summary>
    private async Task<OrderFinalizationResult> DeliverAsync(
        Order order,
        Account account,
        CertificateSigningRequest request,
        IReadOnlySet<Identifier> identifiers,
        CertificateTemplate template,
        string configurationString,
        CertificateSubmissionResult result,
        IssuedCertificate issued,
        string validation,
        RequestOrigin origin)
    {
        string? mismatch = issued.Verify(request, identifiers);
        FinalizationOutcome delivered;

        if (mismatch is not null)
        {
            delivered = new FinalizationOutcome.Mismatch(order, account, request, identifiers, configurationString, result, issued, mismatch);
        }
        else
        {
            // The Renewal Window's start is fixed here, from the Renewal Period the template has now and
            // the lifetime the Certification Authority actually gave the certificate (ADR 0012).
            DateTime issuedAt = clock.GetUtcNow().UtcDateTime;

            var issuance = NewIssuanceRecord.For(
                order,
                template,
                issued,
                request,
                configurationString,
                result.RequestId,
                issuedAt,
                retentionOptions.CurrentValue.CertificateChainCache);
            IssuanceRecord record = issuance.Record;

            if (issuance.TemplateRevisionDiffers)
            {
                Log.TemplateRevisionDiffers(
                    logger,
                    order.CertificationAuthorityName!,
                    issued.SerialNumber,
                    result.RequestId,
                    order.Id,
                    record.TemplateRevision,
                    template.Name,
                    template.MajorRevision);
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            IssuanceRecordCommit commit = await orders
                .TryRecordIssuanceAsync(order, issuance, order.PredecessorCertificate, clock, logger, CancellationToken.None)
                .ConfigureAwait(false);

            delivered = new FinalizationOutcome.Issued(
                order,
                account,
                request,
                identifiers,
                template,
                configurationString,
                result,
                issued,
                record,
                commit,
                validation,
                origin);
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await outcomes.RecordAsync(delivered, CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>
    /// The <c>badCSR</c> detail for a CSR whose names are not exactly the Order's: the names it has
    /// that the Order is not for, and the Order's names it leaves out, each list bounded.
    /// </summary>
    /// <param name="extra">The CSR's names the Order is not for, in the order the CSR carries them.</param>
    /// <param name="missing">The Order's names the CSR leaves out, in the Order's stable order.</param>
    private static string DescribeDifference(IReadOnlyList<Identifier> extra, IReadOnlyList<Identifier> missing)
    {
        List<string> parts = [];

        if (extra.Count > 0)
        {
            parts.Add($"names {DescribeSome(extra)}, which the Order is not for");
        }

        if (missing.Count > 0)
        {
            parts.Add($"leaves out {DescribeSome(missing)}, which the Order is for");
        }

        return $"The CSR {string.Join(", and ", parts)}. The subject alternative names must be exactly the Order's identifiers.";
    }

    /// <summary>
    /// At most <see cref="MaximumNamesDescribed"/> of the values, each echoed as a problem document may
    /// echo a value from the request (<see cref="ProblemDetail.Echo"/>), and the count of the rest:
    /// the names come from the CSR, which may carry as many as fit in the request.
    /// </summary>
    private static string DescribeSome(IReadOnlyList<Identifier> identifiers)
    {
        string named = string.Join(", ", identifiers.Take(MaximumNamesDescribed).Select(identifier => ProblemDetail.Echo(identifier.Value)));

        return identifiers.Count > MaximumNamesDescribed
            ? string.Create(CultureInfo.InvariantCulture, $"{named} and {identifiers.Count - MaximumNamesDescribed} more")
            : named;
    }

    internal static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Finalizing Order {OrderId} could not sign the request with Request Agent Certificate {Thumbprint}: {Reason} " +
                "Nothing was submitted, the Order is still ready, and the client was told to send the same finalize again. " +
                "Discovery reads the host's certificate store again at its next cycle.")]
        public static partial void RequestAgentSigningFailed(
            ILogger logger,
            Exception exception,
            string orderId,
            string thumbprint,
            string reason);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Finalizing Order {OrderId} of Account {AccountId} with CSR hash {CsrHash}: the CSR carries the request attributes {RequestAttributes}.")]
        public static partial void CsrRequestAttributes(
            ILogger logger,
            string orderId,
            string accountId,
            string csrHash,
            string requestAttributes);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Finalizing Order {OrderId} of Account {AccountId} was refused: the CSR names {CsrNames} but the Order is for " +
                "{OrderNames}. The client was told the names that differ, at most five on each side.")]
        public static partial void NamesDifferFromTheOrder(
            ILogger logger,
            string csrNames,
            string orderNames,
            string accountId,
            string orderId);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Finalizing Order {OrderId} of Account {AccountId} was refused: its Profile {CertificateTemplate} is no longer Servable, " +
                "and the client was told only that it is no longer offered. {Defect}")]
        public static partial void ProfileStoppedBeingServable(
            ILogger logger,
            string certificateTemplate,
            string defect,
            string accountId,
            string orderId);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Finalizing Order {OrderId} of Account {AccountId} was refused: its Profile {CertificateTemplate} is no longer " +
                "published by any Certification Authority this ACME Server knows, and the client was told the name is unknown.")]
        public static partial void ProfileVanished(
            ILogger logger,
            string certificateTemplate,
            string accountId,
            string orderId);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Submitting Order {OrderId} to Certification Authority {CertificationAuthority} failed. CSR hash {CsrHash}. " +
                "The next Certification Authority publishing the Certificate Template is tried, if there is one.")]
        public static partial void SubmissionFailed(
            ILogger logger,
            Exception exception,
            string orderId,
            string certificationAuthority,
            string csrHash);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Submitting Order {OrderId} to Certification Authority {CertificationAuthority} failed in a way that may have " +
                "left the request there. CSR hash {CsrHash}. No other Certification Authority is tried, so that no second " +
                "certificate is issued for it, and the Order fails as an orphaned submission.")]
        public static partial void SubmissionOutcomeUnknown(
            ILogger logger,
            Exception exception,
            string orderId,
            string certificationAuthority,
            string csrHash);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Order {OrderId} was not submitted to Certification Authority {CertificationAuthority}: another writer, normally " +
                "the orphan sweep, changed the Order while the Certification Authorities before it were tried, and it is now " +
                "{OrderStatus}. No further Certification Authority is tried, and the client sees the Order as it is stored.")]
        public static partial void SubmissionStoppedAfterLostIntent(
            ILogger logger,
            string orderId,
            string certificationAuthority,
            string orderStatus);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Certification Authority {CertificationAuthority} refused to let this ACME Server submit Order {OrderId} " +
                "(CSR hash {CsrHash}): {Reason} The next Certification Authority publishing the Certificate Template is " +
                "tried, if there is one; this one stays reachable.")]
        public static partial void SubmissionRefused(
            ILogger logger,
            string orderId,
            string certificationAuthority,
            string csrHash,
            string reason);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Certification Authority {CertificationAuthority} issued certificate {SerialNumber} (request {RequestId}) " +
                "for Order {OrderId} from revision {IssuedRevision} of Certificate Template {CertificateTemplate}, while discovery " +
                "holds revision {DiscoveredRevision}. The Issuance Record keeps the revision the certificate states, so renewal " +
                "information compares that one. The Certification Authority or discovery has not yet seen the template's latest change.")]
        public static partial void TemplateRevisionDiffers(
            ILogger logger,
            string certificationAuthority,
            string serialNumber,
            int requestId,
            string orderId,
            int issuedRevision,
            string certificateTemplate,
            int discoveredRevision);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Certificate {SerialNumber} at Certification Authority {CertificationAuthority} was not revoked, because " +
                "revocation is disabled (Acme:Revocation:Enabled). It stays valid there and requires manual revocation: " +
                "revoke it with the Certification Authority's own tools.")]
        public static partial void RevocationDisabled(ILogger logger, string serialNumber, string certificationAuthority);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Revoking certificate {SerialNumber} at Certification Authority {CertificationAuthority} failed. " +
                "It stays valid there and must be revoked by hand.")]
        public static partial void RevocationFailed(
            ILogger logger,
            Exception exception,
            string serialNumber,
            string certificationAuthority);
    }
}
