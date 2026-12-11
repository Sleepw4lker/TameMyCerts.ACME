namespace TameMyCerts.Acme.Server.RateLimiting;

/// <summary>
/// Every limit the ACME Server applies: three counted against the client address, three against
/// the Account, two against the address for want of an Account to count them against, one against
/// the Identifiers an address orders, one against an Account and an Identifier together, and one
/// against the Identifier set of the certificate ordered.
/// </summary>
/// <remarks>
/// These are counted per process (ADR 0025), except the duplicate certificate limit, which is
/// counted from the database (ADR 0076). The limiter counts in process memory, so an application
/// pool recycle resets it. Stated so that nobody sizes a deployment on the assumption that the
/// number is a ceiling.
/// </remarks>
public sealed class RateLimitingOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Acme:RateLimiting";

    /// <summary>The off switch. Off means no limit of any kind is applied.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// The limit on newAccount, counted against the client address: ten per three hours by default,
    /// Let's Encrypt's production value. Accounts cost nothing and every Account-scoped limit
    /// multiplies with their number, so this keeps Account creation sane; the rows one address can
    /// make the ACME Server write are bounded by <see cref="NewOrderIdentifiers"/> (ADR 0049).
    /// </summary>
    public RateLimitPolicyOptions NewAccount { get; set; } = new()
    {
        PermitLimit = 10,
        Window = TimeSpan.FromHours(3),
    };

    /// <summary>
    /// The limit on nonces a client address may obtain without consuming one, six hundred a minute
    /// by default: a fetch from newNonce, or a <c>badNonce</c> refusal, which carries a fresh nonce
    /// for the retry. Both are counted in one window (ADR 0065). A POST that consumed a nonce gets
    /// its next one without spending a permit, since it leaves the nonce table no larger.
    /// </summary>
    public RateLimitPolicyOptions Nonce { get; set; } = new()
    {
        PermitLimit = 600,
        Window = TimeSpan.FromMinutes(1),
    };

    /// <summary>
    /// Fetching a certificate back from the Certification Authority once the cached chain is gone
    /// (ADR 0022): a round trip to the CA per request, and the one thing a caller holding an old
    /// certificate URL can make the CA do, so tighter than anything served from the database. A
    /// client needs one such read per certificate it comes back for.
    /// </summary>
    public RateLimitPolicyOptions CertificateRetrieval { get; set; } = new()
    {
        PermitLimit = 10,
        Window = TimeSpan.FromMinutes(1),
    };

    /// <summary>
    /// The limit on placing Orders, counted against the Account rather than the address: three hundred
    /// per three hours by default, Let's Encrypt's value: it caps how many hosts one Account can make the
    /// ACME Server probe, and a real deployment needs a small fraction of this. An Order a Renewal Exemption
    /// covers takes no permit at all (ADR 0049).
    /// </summary>
    public RateLimitPolicyOptions NewOrder { get; set; } = new()
    {
        PermitLimit = 300,
        Window = TimeSpan.FromHours(3),
    };

    /// <summary>
    /// The budget of Identifiers one client address may order, counted at newOrder: four thousand
    /// per three hours by default. An Order takes as many permits as it has Identifiers, all at
    /// once, because what fills the database is the Authorizations and Challenges an Identifier
    /// makes (about 2.15 KB each), not the Orders. Every other storage-relevant limit is per Account
    /// and an address accumulates Accounts, so this is the one bound on what a single address can make
    /// the database hold. An Order a Renewal Exemption covers does not count (ADR 0049). It must be
    /// at least <see cref="Domain.Orders.Order.MaximumIdentifiers"/>, or a maximal Order could never
    /// be placed.
    /// </summary>
    public RateLimitPolicyOptions NewOrderIdentifiers { get; set; } = new()
    {
        PermitLimit = 4000,
        Window = TimeSpan.FromHours(3),
    };

    /// <summary>
    /// The duplicate certificate limit: five certificates for exactly the same set of Identifiers
    /// in seven days, across all Accounts, checked at newOrder and counted from the Issuance Records
    /// (ADR 0076). The one limit here that survives an application pool recycle. An Order carrying a
    /// Replacement Claim that earns a Renewal Exemption is not checked; one that earns it by its
    /// Identifier set alone is (ADR 0049).
    /// </summary>
    public DuplicateCertificateLimitOptions DuplicateCertificate { get; set; } = new();

    /// <summary>
    /// The limit on Challenge attempts an Account may start, counted against the Account: a
    /// hundred a minute, which is <see cref="Domain.Orders.Order.MaximumIdentifiers"/>, so one
    /// maximal Order's Challenges all fit in a single window. This is what bounds outbound probes:
    /// an Order may name a hundred Identifiers and a <c>dns</c> Identifier is offered three Challenge
    /// types, so the Order limit on its own would bound them only at three hundred times its number.
    /// </summary>
    public RateLimitPolicyOptions ChallengeAttempt { get; set; } = new()
    {
        PermitLimit = 100,
        Window = TimeSpan.FromMinutes(1),
    };

    /// <summary>
    /// The limit on failed Validations, counted against an Account and a canonical Identifier
    /// together: five an hour by default, Let's Encrypt's value. Spent when Validation makes an
    /// Authorization invalid, and when the client deactivates a pending Authorization that has
    /// already failed an attempt; asked at newOrder for every Identifier, so that a client looping
    /// on a host that cannot be validated stops making this ACME Server connect to it and stops
    /// leaving invalid Orders behind. A Renewal Exemption does not release an Order from it: an
    /// Identifier that keeps failing fails whether or not the Order renews something (ADR 0049).
    /// </summary>
    public RateLimitPolicyOptions FailedValidation { get; set; } = new()
    {
        PermitLimit = 5,
        Window = TimeSpan.FromHours(1),
    };

    /// <summary>
    /// The limit on key rollovers an Account may make, counted against the Account: ten a day.
    /// Every rollover writes an Audit Event and an Account Key History row that stays as long as the
    /// Account does, so without a limit an Account alternating between two keys could fill the
    /// audit channel at line rate (ADR 0049). A client rolls its key when it is compromised or on a
    /// schedule measured in months, so ten a day is far beyond any legitimate use.
    /// </summary>
    public RateLimitPolicyOptions KeyChange { get; set; } = new()
    {
        PermitLimit = 10,
        Window = TimeSpan.FromDays(1),
    };

    /// <summary>
    /// The limit on POSTs whose JWS does not verify, per client address: twenty a minute, which a
    /// correct client never spends one of. A stale nonce does not count — RFC 8555 §6.5 requires
    /// the client to retry, so a busy correct client produces them steadily.
    /// </summary>
    public RateLimitPolicyOptions VerificationFailure { get; set; } = new()
    {
        PermitLimit = 20,
        Window = TimeSpan.FromMinutes(1),
    };

    /// <summary>
    /// The limit on revocation requests for a certificate this ACME Server has no Issuance Record
    /// for, per client address: twenty a minute. Counted only on that refusal, never on a
    /// revocation performed, so that a compromise response revoking fifty certificates at once is
    /// not throttled. Per address because revokeCert may be signed with the certificate's own key
    /// and so need no Account at all.
    /// </summary>
    public RateLimitPolicyOptions RevocationRefusal { get; set; } = new()
    {
        PermitLimit = 20,
        Window = TimeSpan.FromMinutes(1),
    };
}
