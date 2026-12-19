using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>
/// Order admission: whether a newOrder that Order reuse did not answer may place an Order, and
/// whether that Order is exempt or counted (ADR 0049, ADR 0076). The admitted Order is then saved
/// through <see cref="PlaceAsync"/>, which is where its Renewal Exemption is finally granted or
/// lost.
/// </summary>
/// <remarks>
/// <para>
/// The checks run in a fixed order: the failed Validation limit; the Replacement Claim; the
/// Issuance Record the Order renews, by its claim or by the Identifier set the Account holds; the
/// newOrder permit and the Identifier budget, unless the Order earns the Renewal Exemption; the
/// refusal of a claim that did not stand; and the duplicate certificate limit with its Audit Event.
/// </para>
/// <para>
/// A Replacement Claim is judged first, before any Identifier, because it is a statement about the
/// Order as a whole: a client that named the wrong Predecessor Certificate is better told so than
/// handed a refusal about one of its names (ADR 0046).
/// </para>
/// <para>
/// The newOrder limit is taken between the claim and the Identifiers, and that position is
/// load-bearing (ADR 0049). It comes after the claim is judged, because only a judged claim can
/// earn the Renewal Exemption, and a refused one also forfeits the exemption a held Identifier set
/// would earn; and before either refusal is returned, because both are oracles: one says whether an
/// address is inside a deployment's ranges, the other whether this ACME Server issued a given
/// certificate and to whom. Each is a synchronous answer costing one request and sending no packet
/// anywhere, so if a refused Order were free an Account could ask either question without limit.
/// The Identifier refusals are <see cref="OrderPlacement"/>'s, asked once an Order is admitted.
/// </para>
/// <para>
/// The Renewal Exemption is decided on the Issuance Record as it was read. Two Orders arriving
/// together can both read it unmarked; the mark is written conditionally in the same transaction as
/// the Order (<see cref="OrderStore.TryAddWithRenewalExemptionAsync"/>), so only one of them is
/// granted the exemption, and <see cref="PlaceAsync"/> counts the other after all. That race can
/// only be decided once the Order is built, which is why admitting and placing are two calls.
/// </para>
/// </remarks>
public sealed partial class OrderAdmission(
    OrderStore orders,
    IssuanceRecordStore records,
    FailedValidationRateLimiter failedValidations,
    NewOrderRateLimiter limiter,
    NewOrderIdentifierRateLimiter identifierBudget,
    ProfileCatalog profiles,
    IOptionsMonitor<RateLimitingOptions> options,
    IAuditSink audit,
    CorrelationContext correlation,
    TimeProvider clock,
    ILogger<OrderAdmission> logger)
{
    /// <summary>
    /// Admits an Order, exempt or counted, or refuses it before anything is written when a limit
    /// refuses it or its Replacement Claim does not stand.
    /// </summary>
    /// <param name="account">The Account that asked.</param>
    /// <param name="identifiers">The Identifiers the Order is for, as the newOrder request read them.</param>
    /// <param name="claim">The Replacement Claim the Order carries, or null when it named no Predecessor Certificate.</param>
    /// <param name="origin">Where the request came from, which the Audit Event of a duplicate certificate refusal names.</param>
    /// <param name="address">The partition key of the client address, which the Identifier budget is counted against.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    public async Task<OrderAdmissionResult> AdmitAsync(
        Account account,
        IReadOnlyList<Identifier> identifiers,
        ReplacementClaim? claim,
        RequestOrigin origin,
        string address,
        CancellationToken cancellationToken)
    {
        // Before anything else is spent or looked up, so that a refusal takes no newOrder permit
        // and no Identifier permit, writes nothing and answers no question but one about the
        // Account's own failures. A Renewal Exemption does not release an Order from it: an
        // Identifier that keeps failing fails whether or not the Order renews something (ADR 0049).
        if (failedValidations.RefusedAmong(account.Id, identifiers, out TimeSpan timeLeft) is Identifier failing)
        {
            return OrderAdmissionResult.Refused(RateLimitRejection.FailedValidationProblemFor(
                timeLeft,
                failing,
                failedValidations.PermitLimit,
                failedValidations.Window));
        }

        IssuanceRecord? predecessor = null;
        AcmeProblem? claimRefusal = null;

        if (claim is not null)
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            (claimRefusal, predecessor) = await JudgeClaimAsync(account, identifiers, claim, cancellationToken)
                .ConfigureAwait(false);
        }

        // A refused claim earns no exemption of either kind, and the permit is taken before the
        // refusal is returned: judging a claim is a lookup that says whether this ACME Server
        // issued a given certificate and to whom, which is an oracle of the same kind as the
        // Identifier check placement makes after admission and must cost the same. Otherwise a
        // claim that earns nothing still leaves the Identifier set, which may renew a certificate
        // the Account holds.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IssuanceRecord? renewed = claimRefusal is not null
            ? null
            : ReleasesReplacementOf(predecessor)
                ? predecessor
                : await RenewedAsync(account, identifiers, cancellationToken).ConfigureAwait(false);
        Admission admission = new(account, identifiers, origin, address, renewed);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await RefusalAsync(admission, claimRefusal, cancellationToken).ConfigureAwait(false) is AcmeProblem refused
            ? OrderAdmissionResult.Refused(refused)
            : OrderAdmissionResult.Admitted(admission);
    }

    /// <summary>
    /// Saves an admitted Order with its Authorizations, granting the Renewal Exemption it was
    /// admitted under in the same save; or refuses it, writing nothing, when it lost that exemption
    /// to another Order meanwhile and the limits it is then counted against refuse it.
    /// </summary>
    /// <param name="admission">What <see cref="AdmitAsync"/> admitted.</param>
    /// <param name="order">The Order built for it, created at the moment the exemption is granted at.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    /// <returns>Null when the Order was saved; otherwise the problem document that refused it.</returns>
    public async Task<AcmeProblem?> PlaceAsync(Admission admission, Order order, CancellationToken cancellationToken)
    {
        // The exemption is granted in the same save as the Order, and only if the certificate
        // renewed has granted none meanwhile (ADR 0049). An Order that loses that race to
        // another one placed at the same moment is counted after all, exactly as it would have
        // been had it arrived a moment later: the permits are taken and the duplicate certificate
        // limit is asked. What it has already been told and checked holds as it is.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        bool placed = admission.IsExempt
            && await orders.TryAddWithRenewalExemptionAsync(order, admission.Renewed, order.CreatedAtUtc, cancellationToken).ConfigureAwait(false);

        if (!placed)
        {
            if (admission.IsExempt)
            {
                Log.ExemptionAlreadyGranted(logger, admission.Renewed.Id, admission.Account.Id);

                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                AcmeProblem? refused = await RefusalAsync(admission.Counted(), null, cancellationToken).ConfigureAwait(false);

                if (refused is not null)
                {
                    return refused;
                }
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await orders.AddAsync(order, cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    /// <summary>
    /// The tail every admission runs, the first time and again for an Order that lost its Renewal
    /// Exemption: the newOrder permit and the Identifier budget unless the Order is exempt, then the
    /// refusal of a claim that did not stand, then the duplicate certificate limit unless the Order
    /// is exempt. Null when the Order may be placed.
    /// </summary>
    private async Task<AcmeProblem?> RefusalAsync(
        Admission admission,
        AcmeProblem? claimRefusal,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        NewOrderAllowanceResult decision = await DecideAsync(admission, cancellationToken).ConfigureAwait(false);

        if (!decision.IsAllowed)
        {
            return decision.Problem;
        }

        if (claimRefusal is not null)
        {
            return claimRefusal;
        }

        // After the claim is judged, so that a renewal the Renewal Exemption covers is not asked
        // again: one through a Replacement Claim is not counted as a duplicate, and one of a held
        // Identifier set was exempted only because the limit allowed it. After the newOrder permit,
        // so that a client looping on a refused Order is held to the newOrder limit and the Audit
        // Event of a refusal cannot be minted faster than that allows (ADR 0076). Before any
        // Authorization is created or Identifier probed.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return decision.IsExempt
            ? null
            : await DuplicateRefusalAsync(admission, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The certificate an Order with no Replacement Claim that earns the exemption renews, when it
    /// can grant the Renewal Exemption (ADR 0049): the Account's own, for exactly this Identifier
    /// set, not expired longer than <see cref="IssuanceRecord.RenewableAfterExpiry"/>, and with no
    /// exemption granted yet. Only the Account's own certificates are looked at, so the answer says
    /// nothing the Account does not already know. Null as well when the duplicate certificate limit
    /// is spent for the set: its refusal is an Audit Event, which must not come without a newOrder
    /// permit, so such an Order is counted and then refused as any other (ADR 0076).
    /// </summary>
    private async Task<IssuanceRecord?> RenewedAsync(
        Account account,
        IReadOnlyList<Identifier> identifiers,
        CancellationToken cancellationToken)
    {
        DateTime now = clock.GetUtcNow().UtcDateTime;
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IssuanceRecord? held = await records
            .FindRenewableAsync(account.Id, Identifier.SetHash(identifiers), now - IssuanceRecord.RenewableAfterExpiry, cancellationToken)
            .ConfigureAwait(false);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return held is not null && await DuplicatesAllowAsync(identifiers, cancellationToken).ConfigureAwait(false)
            ? held
            : null;
    }

    /// <summary>
    /// The three checks RFC 9773 §5 asks of a Replacement Claim: the problem document that
    /// refuses it, or the Predecessor Certificate it stands on, which is what the Renewal
    /// Exemption is then judged against. A Predecessor Certificate this ACME Server has no
    /// Issuance Record for is refused as the renewal information resource refuses the same
    /// certificate, so that one certificate gets one answer from both: it is not ours to speak
    /// about. The claim's own bound is one Order at a time, which an Account can end at will by
    /// making its Order invalid; what keeps a Renewal Exemption from being farmed off a single
    /// certificate is the record of it on the Predecessor Certificate (ADR 0049).
    /// </summary>
    private async Task<(AcmeProblem? Refusal, IssuanceRecord? Predecessor)> JudgeClaimAsync(
        Account account,
        IReadOnlyList<Identifier> identifiers,
        ReplacementClaim claim,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IssuanceRecord? predecessor = await records
            .FindByIssuerKeyIdentifierAndSerialNumberAsync(
                claim.Predecessor.IssuerKeyIdentifier,
                claim.Predecessor.SerialNumber,
                cancellationToken)
            .ConfigureAwait(false);

        if (predecessor is null)
        {
            return (AcmeProblem.CertificateNotIssuedHere(
                "The replaces field names a certificate this ACME Server holds no record of issuing, so it cannot be " +
                "replaced here. Place the Order without a replaces field."), null);
        }

        if (!string.Equals(predecessor.AccountId, account.Id, StringComparison.Ordinal))
        {
            return (AcmeProblem.Unauthorized(
                "The replaces field names a certificate another Account ordered; only the Account that ordered a certificate may replace it."), null);
        }

        if (!predecessor.SharesIdentifierWith(identifiers))
        {
            return (AcmeProblem.Malformed(
                "The replaces field names a certificate that covers none of the names this Order is for; an Order may only " +
                "replace a certificate it shares at least one name with."), null);
        }

        if (predecessor.IsReplaced)
        {
            return (AcmeProblem.AlreadyReplaced(
                "The replaces field names a certificate that has already been replaced. Place the Order without a replaces field."), null);
        }

        // A claim is released when the Order holding it becomes invalid, which RFC 9773 §5 says in
        // as many words, so the Order's state at this moment decides and not the status its row
        // happens to hold. Releasing the claim does not give back the Renewal Exemption: the
        // Predecessor Certificate's record says whether it has granted one already (ADR 0049).
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        if (await orders.IsClaimedAsync(claim.CertificateId, clock.GetUtcNow().UtcDateTime, cancellationToken).ConfigureAwait(false))
        {
            return (AcmeProblem.AlreadyReplaced(
                "The replaces field names a certificate another Order is already replacing. Wait for that Order to be " +
                "issued or to expire, or place this one without a replaces field."), null);
        }

        return (null, predecessor);
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "An Order of Account {AccountId} renewing the certificate of Issuance Record {IssuanceRecordId} is counted against the rate limits: another Order was granted the certificate's Renewal Exemption first.")]
        public static partial void ExemptionAlreadyGranted(ILogger logger, string issuanceRecordId, string accountId);
    }
}
