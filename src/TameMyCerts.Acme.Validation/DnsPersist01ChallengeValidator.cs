using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// <c>dns-persist-01</c> (draft-ietf-acme-dns-persist-03): reads the TXT records at
/// <c>_validation-persist.</c> under the Identifier, which a DNS administrator published once to
/// bind the name to one Account and to this ACME Server.
/// </summary>
/// <remarks>
/// <para>
/// The records are read the way <c>dns-01</c> reads its own (<see cref="DnsTxtLookup"/>, ADR 0007):
/// from the zone's authoritative name servers over TCP, with a CNAME followed and every server
/// address bounded by the Query Target ranges. Only the name asked for is read — a wildcard
/// Identifier's base name — and its parents are not: a client's <c>ancestorDomain</c> is declined
/// before a Validation is ever queued.
/// </para>
/// <para>
/// A record counts when it names one of the issuer domain names this ACME Server advertises, binds
/// the name to this Account under any key the Account has used, has not passed its
/// <c>persistUntil</c> second, and, for a wildcard Identifier, carries <c>policy=wildcard</c>. One
/// record that counts is enough. When none does, a record that would have counted but for its
/// <c>persistUntil</c> fails the Challenge as <c>persistExpired</c>; otherwise a record for this
/// ACME Server that cannot be read fails it as <c>malformed</c>, and anything else as
/// <c>unauthorized</c>.
/// </para>
/// <para>
/// The Authorization this proves ends at the record's <c>persistUntil</c> if that is sooner than a
/// proof of control normally lasts. No DNSSEC validation, as for <c>dns-01</c>; the draft's SHOULD
/// is in the standards conformance record.
/// </para>
/// </remarks>
public sealed class DnsPersist01ChallengeValidator(
    IDnsResolver resolver,
    ValidationTargetPolicy targets,
    IAccountKeyHistory keyHistory,
    DnsPersistIssuers issuers,
    IServerUrls urls,
    TimeProvider clock) : IChallengeValidator
{
    /// <summary>The challenge type on the wire.</summary>
    public const string ChallengeType = "dns-persist-01";

    private const string ChallengeLabel = "_validation-persist.";

    /// <summary>The longest name a Validation Domain Name may be, in octets of its presentation form without the trailing dot (RFC 1035 §2.3.4).</summary>
    private const int MaximumValidationDomainNameLength = 253;

    private readonly DnsTxtLookup _lookup = new(resolver, targets, clock);

    /// <inheritdoc/>
    public string Type => ChallengeType;

    /// <summary>
    /// Any DNS name, a wildcard included (the record says whether it covers one), whose record name
    /// fits in a DNS name: draft -03 §6.2 item 2 says of an overlong <c>_validation-persist.&lt;A&gt;</c>
    /// that "The CA MUST NOT query that overlong name or any shortened form of it", so a name of more
    /// than 233 octets is not offered the challenge at all. An IP address is not offered it either.
    /// </summary>
    public bool Supports(Identifier identifier) =>
        identifier.Type is IdentifierType.Dns
        && ChallengeLabel.Length + identifier.WithoutWildcard.Value.Length <= MaximumValidationDomainNameLength;

    /// <inheritdoc/>
    public async Task<ChallengeValidationOutcome> ValidateAsync(
        ChallengeValidationRequest request,
        CancellationToken cancellationToken)
    {
        string domain = request.Identifier.WithoutWildcard.Value;
        string accountUrl = urls.Account(request.AccountId);
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<string> thumbprints =
            await keyHistory.DistinctThumbprintsAsync(request.AccountId, cancellationToken).ConfigureAwait(false);

        // The name itself and the domain-omitted form, for every key the Account has used since
        // this ACME Server began accepting the challenge (§4.2).
        HashSet<string> bound =
        [
            .. thumbprints.SelectMany(thumbprint => new[] { domain, DnsPersistRecord.DomainOmitted }
                .Select(name => DnsPersistRecord.HashedAccountUri(urls.AccountHashPrefix, name, thumbprint, accountUrl))),
        ];

        RecordJudge judge = new(issuers.Names, bound, request.Identifier.IsWildcard, clock.GetUtcNow().UtcDateTime);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await _lookup.ValidateAsync(ChallengeLabel + domain, judge, request.Attempt, cancellationToken).ConfigureAwait(false);
    }

    private sealed class RecordJudge(IReadOnlyList<string> issuerDomainNames, HashSet<string> bound, bool wildcard, DateTime now) : ITxtRecordJudge
    {
        private readonly DateTime _second = now.AddTicks(-(now.Ticks % TimeSpan.TicksPerSecond));

        public ChallengeValidationOutcome? Accepts(IReadOnlyList<string> texts)
        {
            List<DnsPersistRecord> counting = [.. Readable(texts).Where(Counts)];

            if (counting.Count is 0)
            {
                return null;
            }

            // Every record that counts authorizes; the one that lasts longest is the one
            // that decides how long the Authorization may be kept.
            DnsPersistRecord longest = counting.MaxBy(record => record.PersistUntilUtc ?? DateTime.MaxValue)!;

            return longest.PersistUntilUtc is { } until
                ? ChallengeValidationOutcome.SuccessUntil(until)
                : ChallengeValidationOutcome.Success;
        }

        public ChallengeValidationOutcome Rejects(IReadOnlyList<string> texts, string where)
        {
            List<DnsPersistRecord> bindingThisAccount = [.. Readable(texts).Where(record => bound.Contains(record.AccountUri))];

            // Draft -03 §12.3.1: a record is "otherwise qualifying" when it is readable, names this
            // issuer, binds this Account and "satisfies any applicable policy=wildcard requirement";
            // when one such record fails "solely because its well-formed persistUntil timestamp has
            // passed, the CA SHOULD return a persistExpired error". It is reported ahead of a
            // malformed record beside it ("reporting persistExpired when eligible"), and never for a
            // record of another Account or issuer, whose expiry it would disclose.
            if (bindingThisAccount.Any(record => MeetsThePolicy(record) && HasPassed(record)))
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.PersistExpired,
                    $"The TXT record at {where} that binds this name to this Account has passed its persistUntil.");
            }

            string? malformed = texts
                .Select(text => (Kind: DnsPersistRecord.Read(text, issuerDomainNames, out _, out string? problem), Problem: problem))
                .FirstOrDefault(read => read.Kind is DnsPersistRecordKind.Malformed).Problem;

            if (malformed is not null)
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Malformed,
                    $"A TXT record at {where} names this ACME Server as its issuer but cannot be read: {malformed}");
            }

            if (bindingThisAccount.Count > 0)
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Unauthorized,
                    $"The TXT record at {where} that binds this name to this Account does not carry policy=wildcard, " +
                    "which a wildcard Identifier needs.");
            }

            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Unauthorized,
                $"None of the TXT records at {where} names this ACME Server ({string.Join(", ", issuerDomainNames)}) as its issuer " +
                "and binds this name to this Account. Check the issuer domain name and the accounturi against " +
                "the values the directory and the Account give.");
        }

        private bool Counts(DnsPersistRecord record) =>
            bound.Contains(record.AccountUri) && MeetsThePolicy(record) && !HasPassed(record);

        private bool MeetsThePolicy(DnsPersistRecord record) => !wildcard || record.AllowsWildcard;

        /// <summary>
        /// Draft -03 §4.1 item 5: "The record is valid for a validation attempt performed at or
        /// before its persistUntil timestamp". The timestamp counts whole seconds, so the attempt's
        /// moment is taken to its second.
        /// </summary>
        private bool HasPassed(DnsPersistRecord record) => record.PersistUntilUtc < _second;

        private IEnumerable<DnsPersistRecord> Readable(IReadOnlyList<string> texts)
        {
            foreach (string text in texts)
            {
                if (DnsPersistRecord.Read(text, issuerDomainNames, out DnsPersistRecord? record, out _) is DnsPersistRecordKind.Readable)
                {
                    yield return record!;
                }
            }
        }
    }
}
