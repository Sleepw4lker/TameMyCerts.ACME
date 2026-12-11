namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// A registered public key, global to the ACME Server rather than tied to any Certification
/// Authority or Certificate Template (ADR 0050). Has no Active Directory identity.
/// </summary>
public sealed class Account : IVersioned
{
    /// <summary>
    /// The opaque identifier in the Account's URL. Permanent: at least one client caches the URL
    /// forever and replays it verbatim, so nothing may ever change or reuse it.
    /// </summary>
    public required string Id { get; init; }

    /// <summary>
    /// The RFC 7638 thumbprint of <see cref="PublicKey"/>, which is what the Account is keyed by.
    /// Changes only through <see cref="ChangeKey"/>.
    /// </summary>
    public required string Thumbprint { get; set; }

    /// <summary>The key in its canonical JWK form (<see cref="AccountKey.CanonicalJwk"/>). Changes only through <see cref="ChangeKey"/>.</summary>
    public required string PublicKey { get; set; }

    /// <summary>Where the Account stands (RFC 8555 §7.1.2). Only a valid Account's signature is honoured.</summary>
    public AccountStatus Status { get; set; } = AccountStatus.Valid;

    /// <summary>What the client sent as <c>termsOfServiceAgreed</c> when it registered the Account, kept as given.</summary>
    public bool TermsOfServiceAgreed { get; set; }

    /// <summary>When the Account was registered.</summary>
    public required DateTime CreatedAtUtc { get; init; }

    /// <summary>
    /// When the Account's key last signed a request that verified, to the granularity of
    /// <see cref="SeenGranularity"/>; the registration time until then. What <see cref="IsDormant"/> judges.
    /// </summary>
    public required DateTime LastSeenAtUtc { get; set; }

    /// <inheritdoc/>
    public Guid Version { get; set; } = Guid.NewGuid();

    /// <summary>
    /// How much older the stored last-seen time must be before a verified request writes a new one,
    /// so that an Account costs at most one extra write a day rather than one per request.
    /// </summary>
    public static readonly TimeSpan SeenGranularity = TimeSpan.FromDays(1);

    /// <summary>
    /// Notes that the Account's key signed a request that verified at <paramref name="nowUtc"/>,
    /// deactivated Accounts included. Returns whether the last-seen time moved, that is, whether
    /// there is anything to save.
    /// </summary>
    public bool MarkSeen(DateTime nowUtc)
    {
        if (nowUtc - LastSeenAtUtc <= SeenGranularity)
        {
            return false;
        }

        LastSeenAtUtc = nowUtc;

        return true;
    }

    /// <summary>
    /// Whether this is a Dormant Account (ADR 0021): it holds no Issuance Record and no Order, and
    /// its key has signed nothing for longer than <paramref name="dormancyPeriod"/>. The Account's
    /// status plays no part. The retention sweep's query states the same rule in SQL.
    /// </summary>
    public bool IsDormant(bool holdsIssuanceRecord, bool holdsOrder, DateTime nowUtc, TimeSpan dormancyPeriod) =>
        !holdsIssuanceRecord && !holdsOrder && LastSeenAtUtc < DormantBefore(nowUtc, dormancyPeriod);

    /// <summary>
    /// The time before which an Account's last-seen time makes it dormant. A period longer than
    /// the calendar reaches back is how a deployment asks for never, and gives a time no Account was
    /// seen before rather than an arithmetic overflow.
    /// </summary>
    // Stryker disable once Equality: at equality nowUtc - dormancyPeriod is DateTime.MinValue, the value the other branch gives
    public static DateTime DormantBefore(DateTime nowUtc, TimeSpan dormancyPeriod) =>
        dormancyPeriod >= nowUtc - DateTime.MinValue ? DateTime.MinValue : nowUtc - dormancyPeriod;

    /// <summary>
    /// The client walked away (RFC 8555 §7.3.6). There is no way back: nothing the key signs is
    /// honoured again.
    /// </summary>
    public void Deactivate() => Status = AccountStatus.Deactivated;

    /// <summary>
    /// A key rollover (RFC 8555 §7.3.5): the Account becomes another key. Its identifier, and so
    /// its URL, stays what it was, since that URL is what the client keeps.
    /// </summary>
    public void ChangeKey(string thumbprint, string canonicalJwk)
    {
        Thumbprint = thumbprint;
        PublicKey = canonicalJwk;
    }
}
