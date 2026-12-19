using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Capacity;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>
/// Places an Order: one Authorization per Identifier, reusing a valid one within its reuse window
/// and offering the Challenges the Identifier can be validated by otherwise. An Order the Account
/// has not finished for the very same request is returned instead of placing another (ADR 0077).
/// </summary>
/// <remarks>
/// <para>
/// An Identifier that names an address this ACME Server will not connect to is refused here rather
/// than left to fail its Challenge: the answer is known when the Order is placed, and a client is
/// better told so at once (ADR 0044). A DNS name cannot be judged this way — what it resolves to is
/// only known when the Challenge is attempted — so the Validation engine checks every target again.
/// Since ADR 0045 that answer can come from a deployment's own ranges and not only from the fixed
/// classes, so placing an Order also tells an Account a little about how those ranges are drawn;
/// `docs/operations/security.md` states that disclosure rather than leaving it to be found.
/// </para>
/// <para>
/// A Profile the Order names is resolved before anything else, and the database size limit is asked
/// after it (ADR 0021), so that a client is told about the name it sent even while nothing can be
/// placed; both come before the reuse of an unfinished Order is even looked for.
/// </para>
/// <para>
/// Everything from the failed Validation limit to the duplicate certificate limit, the Replacement
/// Claim and the Renewal Exemption among it, is <see cref="OrderAdmission"/>'s, asked once no
/// unfinished Order is reused. The Identifiers are judged only after it has admitted the Order,
/// since the newOrder permit must be taken before an Identifier refusal is returned (ADR 0049); and
/// the Order it admitted is saved through it, since only the save decides whether a Renewal
/// Exemption still stands.
/// </para>
/// </remarks>
public sealed partial class OrderPlacement(
    NamedProfile namedProfile,
    DatabaseCapacityMonitor capacity,
    OrderStore orders,
    AuthorizationStore authorizations,
    ChallengeOffering offering,
    ValidationTargetPolicy targets,
    OrderAdmission admission,
    TimeProvider clock,
    ILogger<OrderPlacement> logger)
{
    /// <summary>
    /// Places and saves an Order for the Account, or refuses it before anything is written when the
    /// Profile it names cannot be served, the database is full, a limit refuses it, or an
    /// Identifier cannot be validated by any Challenge offered.
    /// </summary>
    /// <param name="account">The Account that asked.</param>
    /// <param name="profileName">
    /// The Profile the Order names, or null when the client named none and the template is chosen
    /// at finalization. A named one must be a Servable Certificate Template; the Order keeps its
    /// name as spelled now and its OID, by which finalization finds it again (ADR 0063).
    /// </param>
    /// <param name="identifiers">The Identifiers the Order is for, as the newOrder request read them.</param>
    /// <param name="claim">The Replacement Claim the Order carries, or null when it named no Predecessor Certificate.</param>
    /// <param name="origin">Where the request came from, which the Audit Event of a duplicate certificate refusal names.</param>
    /// <param name="address">The partition key of the client address, which the Identifier budget is counted against.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    public async Task<OrderPlacementResult> PlaceAsync(
        Account account,
        string? profileName,
        IReadOnlyList<Identifier> identifiers,
        ReplacementClaim? claim,
        RequestOrigin origin,
        string address,
        CancellationToken cancellationToken)
    {
        (AcmeProblem? profileRefusal, CertificateTemplate? certificateTemplate) = namedProfile.Resolve(profileName, account);

        if (profileRefusal is not null)
        {
            return OrderPlacementResult.Refused(profileRefusal);
        }

        // Refused at the limit (ADR 0021), after the request has been judged on its own terms so
        // that a malformed one is still told so. Everything an Order already placed needs — its
        // Authorizations, finalization, the certificate — is not refused here.
        if (capacity.IsFull)
        {
            return OrderPlacementResult.Refused(AcmeProblem.DatabaseFull("placing an Order"));
        }

        string identifierSetHash = Identifier.SetHash(identifiers);
        DateTime now = clock.GetUtcNow().UtcDateTime;

        // Asked first, as Boulder's RA asks GetOrderForNames before it spends anything: the request
        // is one the Account already placed and has not finished, so answering it creates no
        // Authorization, probes no Identifier, reaches no Certification Authority and issues
        // nothing. It therefore takes no newOrder permit and is not counted as a duplicate
        // certificate, and it is no oracle either, since it can only hand back the Account's own
        // Order (ADR 0077). The claim of a reused Order was judged when that Order was placed.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        Order? existing = await orders
            .FindReusableAsync(account.Id, identifierSetHash, certificateTemplate?.Oid, claim?.CertificateId, now, cancellationToken)
            .ConfigureAwait(false);

        if (existing is not null)
        {
            Log.Reused(logger, existing.Id, account.Id);

            return OrderPlacementResult.Placed(existing);
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        OrderAdmissionResult admitted = await admission
            .AdmitAsync(account, identifiers, claim, origin, address, cancellationToken)
            .ConfigureAwait(false);

        if (!admitted.IsAdmitted)
        {
            return OrderPlacementResult.Refused(admitted.Problem);
        }

        // Every Identifier is checked before anything is written, so that a refused Order leaves
        // nothing behind.
        Dictionary<Identifier, IReadOnlyList<string>> offers = [];

        foreach (Identifier identifier in identifiers)
        {
            if (targets.RefusalFor(identifier) is string refusal)
            {
                return OrderPlacementResult.Refused(new AcmeProblem
                {
                    Type = AcmeProblemTypes.RejectedIdentifier,
                    Status = StatusCodes.Status400BadRequest,
                    Detail = refusal,
                });
            }

            IReadOnlyList<string> types = offering.TypesFor(identifier);

            if (types.Count is 0)
            {
                return OrderPlacementResult.Refused(new AcmeProblem
                {
                    Type = AcmeProblemTypes.RejectedIdentifier,
                    Status = StatusCodes.Status400BadRequest,
                    Detail = $"No challenge type this ACME Server offers can prove control of '{identifier.Value}'.",
                });
            }

            offers[identifier] = types;
        }

        Order order = new()
        {
            Id = OpaqueIdentifier.New(),
            AccountId = account.Id,
            IdentifierSetHash = identifierSetHash,
            CertificateTemplateName = certificateTemplate?.Name,
            CertificateTemplateOid = certificateTemplate?.Oid,
            ProfileNamed = certificateTemplate is not null,
            CreatedAtUtc = now,
            ExpiresAtUtc = now + Order.Lifetime,
            Replaces = claim?.CertificateId,
        };

        // An Authorization about to expire is not reused: the Order would turn invalid before the
        // client could finalize it.
        DateTime reusableUntil = now + Authorization.MinimumRemainingForReuse;

        // One query for all Identifiers, however many the Order names.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyDictionary<Identifier, Authorization> reusable = await authorizations
            .FindReusableAsync(account.Id, offers.Keys, reusableUntil, cancellationToken)
            .ConfigureAwait(false);

        foreach ((Identifier identifier, IReadOnlyList<string> types) in offers)
        {
            order.Authorizations.Add(reusable.GetValueOrDefault(identifier) ?? NewAuthorization(account, identifier, types, now));
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        if (await admission.PlaceAsync(admitted.Admission, order, cancellationToken).ConfigureAwait(false) is AcmeProblem refused)
        {
            return OrderPlacementResult.Refused(refused);
        }

        // Stryker disable once String: an Order has at least one Identifier, so the fallback is never used.
        string described = Identifier.Describe(order.Identifiers, "no identifier");
        Log.Placed(logger, order.Id, account.Id, described);

        return OrderPlacementResult.Placed(order);
    }

    private static Authorization NewAuthorization(
        Account account,
        Identifier identifier,
        IReadOnlyList<string> challengeTypes,
        DateTime now)
    {
        Authorization authorization = new()
        {
            Id = OpaqueIdentifier.New(),
            AccountId = account.Id,
            IdentifierType = identifier.Type,
            IdentifierValue = identifier.Value,
            CreatedAtUtc = now,
            ExpiresAtUtc = now + Authorization.PendingLifetime,
        };

        foreach (string type in challengeTypes)
        {
            authorization.Challenges.Add(new Challenge
            {
                Id = OpaqueIdentifier.New(),
                AuthorizationId = authorization.Id,
                Type = type,
                Token = Challenge.NewToken(),
                CreatedAtUtc = now,
            });
        }

        return authorization;
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Order {OrderId} was placed by Account {AccountId} for {Identifiers}.")]
        public static partial void Placed(ILogger logger, string orderId, string accountId, string identifiers);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Order {OrderId} of Account {AccountId} was returned again for a newOrder asking for the same.")]
        public static partial void Reused(ILogger logger, string orderId, string accountId);
    }
}
