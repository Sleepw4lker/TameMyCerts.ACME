using System.Diagnostics.CodeAnalysis;
using System.Net;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.RateLimiting;

/// <summary>
/// A fixed window per partition key, asked inside a handler rather than by the middleware in
/// front of it.
/// </summary>
/// <remarks>
/// <para>
/// A middleware decides before a handler runs, so it can only partition on what the request
/// carries on its face — the client address. Four of these limits are the Account's, and an
/// Account is known only once the JWS has been read inside the handler; the others depend on how
/// the handler's work turned out. So every limit is a fixed window held here, from the same
/// configuration, per process (an application pool recycle resets it; ADR 0025, ADR 0049), and
/// asked at the point where the answer is known.
/// </para>
/// <para>
/// Every refusal tells the client how long is left in its window, which is when the request may
/// succeed again (RFC 8555 §6.6). The windows are this server's own (<see cref="FixedWindowPartitions"/>),
/// timed by the injected <see cref="TimeProvider"/>, so that the answer is exact on every runtime.
/// A limit on an operation about to be performed asks <see cref="RefusalAsync"/>, which takes a
/// permit and answers either that there was one or with the finished <c>rateLimited</c> problem,
/// built from the <see cref="Subject"/> the limit counts against and the time left. A refusal that
/// names more than that, in wording of its own, takes the permits itself (<see cref="TryAcquire"/>)
/// and is told the time left with the answer. A limit on <em>failures</em> asks twice, in one
/// operation of its own (<see cref="FailureRateLimiter.CountFailureAsync{T}"/>). Whether the answer
/// carries a <c>Replay-Nonce</c> is the caller's choice, since only the caller knows whether the
/// request consumed one (ADR 0025, ADR 0065).
/// </para>
/// <para>
/// Configuration is read by every request, and a window keeps only when it opened and what it has
/// taken. A reload that passed validation (ADR 0059) therefore reaches every open window at once and
/// resets none (ADR 0049): no edit of the settings file, of this section or another, hands a client
/// a fresh budget.
/// </para>
/// </remarks>
public abstract partial class AcmeRateLimiter : IDisposable
{
    /// <summary>What a rejection counted against the Account calls the thing it counted against.</summary>
    protected const string AccountSubject = "this Account";

    /// <summary>What a rejection counted against the client address calls it.</summary>
    protected const string AddressSubject = "this address";

    private readonly Func<RateLimitingOptions, RateLimitPolicyOptions> _limit;
    private readonly ILogger _logger;
    private readonly string _name;
    private readonly IOptionsMonitor<RateLimitingOptions> _options;
    private readonly FixedWindowPartitions _windows;

    /// <summary>Builds the limiter from the rate limiting configuration, read afresh by every request.</summary>
    /// <param name="options">The rate limiting configuration, as the last reload that passed validation left it.</param>
    /// <param name="limit">Which of its limits this one is.</param>
    /// <param name="name">The limit's configuration key, for the Diagnostic Log.</param>
    /// <param name="subject">What a rejection names as the thing the limit counted against.</param>
    /// <param name="clock">What times every window.</param>
    /// <param name="logger">Where a rejection is recorded.</param>
    protected AcmeRateLimiter(
        IOptionsMonitor<RateLimitingOptions> options,
        Func<RateLimitingOptions, RateLimitPolicyOptions> limit,
        string name,
        string subject,
        TimeProvider clock,
        ILogger logger)
    {
        _options = options;
        _limit = limit;
        _name = name;
        _logger = logger;
        Subject = subject;
        _windows = new FixedWindowPartitions(clock, CurrentPolicy);
    }

    /// <summary>What a rejection names as the thing this limit counted against.</summary>
    public string Subject { get; }

    /// <summary>How long a window lasts, as configuration has it now, which a refusal in wording of its own names.</summary>
    public TimeSpan Window => _limit(_options.CurrentValue).Window;

    /// <summary>The partition key of the Client Address of a request, which is how the per-address limits here are partitioned.</summary>
    /// <remarks>
    /// The Client Address is the connection's own, or, through a Trusted Proxy, the last hop of its
    /// <c>X-Forwarded-For</c> (<see cref="RequestAddresses"/>), so that every client behind the
    /// proxy has a window of its own. An IPv4-mapped IPv6 address is the IPv4 address it wraps, so
    /// one client has one key on a dual-mode socket; an IPv4 address is kept whole; an IPv6 address
    /// is cut to its /64 prefix, because a host holds a whole /64 and can send from any address in
    /// it. Audit Events, Admin Events and the Diagnostic Log go on recording the full address, an
    /// IPv4-mapped one unwrapped as here (<see cref="ClientAddress"/>).
    /// </remarks>
    /// <param name="context">The request being handled.</param>
    public static string AddressOf(HttpContext context) => AddressOf(RequestAddresses.Of(context).Client);

    /// <summary>The partition key of a client address; see <see cref="AddressOf(HttpContext)"/>.</summary>
    /// <param name="address">The client address, or none.</param>
    public static string AddressOf(IPAddress? address)
    {
        if (address is null)
        {
            // Stryker disable once String: any fixed key no address can render as keeps every request without one in one window.
            return string.Empty;
        }

        return ClientAddress.Network(address, ipv4PrefixLength: 32, ipv6PrefixLength: 64).ToString();
    }

    /// <summary>
    /// How many permits a window holds, as configuration has it now.
    /// </summary>
    public int PermitLimit => _limit(_options.CurrentValue).PermitLimit;

    /// <summary>
    /// Takes a permit for the partition key: null when there was one, or the <c>rateLimited</c>
    /// problem that refuses the request, naming what this limit counts against and, as its
    /// <c>Retry-After</c>, how long is left in the window.
    /// </summary>
    /// <param name="partitionKey">The Account identifier or client address this limit is counted against.</param>
    /// <param name="cancellationToken">A request already cancelled takes no permit.</param>
    public ValueTask<AcmeProblem?> RefusalAsync(string partitionKey, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        return ValueTask.FromResult(
            TryAcquire(partitionKey, 1, out TimeSpan timeLeft) ? null : RateLimitRejection.ProblemFor(timeLeft, Subject));
    }

    /// <summary>
    /// Takes permits for the partition key, all or none: true when they were there, or false with
    /// how long is left in the window, for a refusal in wording of its own. Every other caller asks
    /// <see cref="RefusalAsync"/>.
    /// </summary>
    /// <param name="partitionKey">The Account identifier or client address this limit is counted against.</param>
    /// <param name="permitCount">How many permits the work takes at once; at least one.</param>
    /// <param name="timeLeft">How long is left in the window when refused; zero otherwise.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="permitCount"/> is zero or negative.</exception>
    public bool TryAcquire(string partitionKey, int permitCount, out TimeSpan timeLeft)
    {
        if (_windows.TryAcquire(partitionKey, permitCount, out timeLeft))
        {
            return true;
        }

        Log.Refused(_logger, _name, Subject);

        return false;
    }

    /// <summary>
    /// Whether the window has nothing left, without taking anything: asked before the work a
    /// failure limit counts, so that a caller already over the limit is refused without the work
    /// being done, and told how long is left in the window. It decides nothing for a caller it lets
    /// through: requests in flight together may all find the window open, and the permit the
    /// failure takes afterwards is what bounds them.
    /// </summary>
    /// <param name="partitionKey">What this limit is counted against.</param>
    /// <param name="timeLeft">How long is left in the window when it is spent; zero otherwise.</param>
    protected bool IsSpent(string partitionKey, out TimeSpan timeLeft)
    {
        if (!_windows.IsSpent(partitionKey, out timeLeft))
        {
            return false;
        }

        Log.Refused(_logger, _name, Subject);

        return true;
    }

    /// <summary>
    /// Takes a permit for a failure that has already happened and is not refused: what a limit
    /// on failures counted elsewhere than where it is asked needs. Nothing is logged, since nothing
    /// is refused; a window already spent stays spent.
    /// </summary>
    /// <param name="partitionKey">What this limit is counted against.</param>
    protected void Spend(string partitionKey) => _windows.TryAcquire(partitionKey, 1, out _);

    /// <summary>Disposes the limiter and every window it holds.</summary>
    /// <remarks>
    /// The full dispose pattern is not used, and CA1063 suppressed for it: there is no unmanaged
    /// state here and no finalizer to suppress, every subclass is sealed and adds no state of its
    /// own, and the <c>if (disposing)</c> the pattern asks for would be a branch no test can take
    /// — which the 100% branch coverage floor (ADR 0010) would then fail on.
    /// </remarks>
    [SuppressMessage(
        "Design",
        "CA1063:Implement IDisposable Correctly",
        Justification = "No unmanaged state and every subclass is sealed; see the remarks.")]
    public void Dispose()
    {
        _windows.Dispose();
        // Stryker disable once Statement: there is no finalizer to suppress.
        GC.SuppressFinalize(this);
    }

    private RateLimitPolicyOptions? CurrentPolicy()
    {
        RateLimitingOptions current = _options.CurrentValue;

        return current.Enabled ? _limit(current) : null;
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "The {Limit} rate limit refused a request: {Subject} has spent its window on this node.")]
        public static partial void Refused(ILogger logger, string limit, string subject);
    }
}

/// <summary>
/// Fetching a certificate back from the Certification Authority once its cached chain is gone
/// (ADR 0022), counted against the client address: the one thing a caller holding an old
/// certificate URL can make the CA do, so the tightest limit. Asked inside the certificate
/// resource, because whether a read costs the database one row or the CA a round trip is known
/// only once the Issuance Record is in hand; a read served from the cache never touches it.
/// </summary>
public sealed class CertificateRetrievalRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    TimeProvider clock,
    ILogger<CertificateRetrievalRateLimiter> logger)
    : AcmeRateLimiter(options, current => current.CertificateRetrieval, nameof(RateLimitingOptions.CertificateRetrieval), AddressSubject, clock, logger);

/// <summary>
/// Obtaining a nonce without consuming one, counted against the client address: a fetch from
/// newNonce, or a <c>badNonce</c> refusal, which carries a fresh nonce for the retry. Every nonce
/// is a database row, and these are the two ways an anonymous caller can make the nonce table grow,
/// so they share one window (ADR 0065). Asked inside the newNonce handlers and the JWS reader,
/// because only the reader knows whether a POST was refused for its nonce.
/// </summary>
public sealed class NonceRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    TimeProvider clock,
    ILogger<NonceRateLimiter> logger)
    : AcmeRateLimiter(options, current => current.Nonce, nameof(RateLimitingOptions.Nonce), AddressSubject, clock, logger);

/// <summary>
/// Creating an Account, counted against the client address: Let's Encrypt's
/// <c>NewRegistrationsPerIPAddress</c>. Asked inside newAccount just before the Account is
/// created, so that a look-up of an existing Account, or a request refused for any reason, spends
/// nothing (ADR 0049).
/// </summary>
public sealed class NewAccountRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    TimeProvider clock,
    ILogger<NewAccountRateLimiter> logger)
    : AcmeRateLimiter(options, current => current.NewAccount, nameof(RateLimitingOptions.NewAccount), AddressSubject, clock, logger);

/// <summary>
/// Placing an Order, counted against the Account: the resource that makes the database grow and,
/// through the Authorizations it creates, the only way to make this ACME Server probe a host of
/// the client's naming. An Order covered by a Renewal Exemption is not counted (ADR 0049).
/// </summary>
public sealed class NewOrderRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    TimeProvider clock,
    ILogger<NewOrderRateLimiter> logger)
    : AcmeRateLimiter(options, current => current.NewOrder, nameof(RateLimitingOptions.NewOrder), AccountSubject, clock, logger);

/// <summary>
/// The Identifiers an Order names, counted against the client address: what bounds the rows one
/// address can make the database hold, since every other storage-relevant limit is per Account and
/// an address accumulates Accounts (ADR 0049). An Order takes one permit per Identifier, all at
/// once. An Order a Renewal Exemption covers takes none.
/// </summary>
public sealed class NewOrderIdentifierRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    TimeProvider clock,
    ILogger<NewOrderIdentifierRateLimiter> logger)
    : AcmeRateLimiter(options, current => current.NewOrderIdentifiers, nameof(RateLimitingOptions.NewOrderIdentifiers), AddressSubject, clock, logger);

/// <summary>
/// Starting a Challenge attempt, counted against the Account: one outbound HTTP or DNS probe to a
/// host the client named, so this is what bounds that traffic directly rather than at the Order
/// limit's hundredfold remove.
/// </summary>
public sealed class ChallengeAttemptRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    TimeProvider clock,
    ILogger<ChallengeAttemptRateLimiter> logger)
    : AcmeRateLimiter(options, current => current.ChallengeAttempt, nameof(RateLimitingOptions.ChallengeAttempt), AccountSubject, clock, logger);

/// <summary>
/// A failed Validation, counted against the Account and the canonical Identifier together (ADR
/// 0049): spent by the Validation engine when an Authorization fails, and by the deactivation of a
/// pending Authorization that has failed an attempt; asked at newOrder for every Identifier, before
/// any other limit, so that a refusal spends nothing else and writes nothing.
/// </summary>
/// <remarks>
/// Counted per process, in memory, like every limit here: an application pool recycle resets it.
/// </remarks>
public sealed class FailedValidationRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    TimeProvider clock,
    ILogger<FailedValidationRateLimiter> logger)
    : AcmeRateLimiter(options, current => current.FailedValidation, nameof(RateLimitingOptions.FailedValidation), AccountSubject, clock, logger),
      IFailedValidationCounter
{
    /// <summary>The partition key of an Account and an Identifier: an Account identifier holds no space.</summary>
    /// <param name="accountId">The Account.</param>
    /// <param name="identifier">The Identifier, as its Authorization is keyed.</param>
    // Stryker disable once String: an Account identifier is always 32 hex characters, so the key is unambiguous without the space
    public static string KeyOf(string accountId, Identifier identifier) => accountId + " " + identifier.Canonical;

    /// <inheritdoc/>
    public void Count(string accountId, Identifier identifier) => Spend(KeyOf(accountId, identifier));

    /// <summary>
    /// The first of the Identifiers whose window is spent for the Account, with how long is left in
    /// that window, or null when every one of them may be ordered.
    /// </summary>
    /// <param name="accountId">The Account placing the Order.</param>
    /// <param name="identifiers">The Identifiers the Order names.</param>
    /// <param name="timeLeft">How long is left in the refused Identifier's window; zero when none is refused.</param>
    public Identifier? RefusedAmong(string accountId, IEnumerable<Identifier> identifiers, out TimeSpan timeLeft)
    {
        ArgumentNullException.ThrowIfNull(identifiers);

        foreach (Identifier identifier in identifiers)
        {
            if (IsSpent(KeyOf(accountId, identifier), out timeLeft))
            {
                return identifier;
            }
        }

        timeLeft = TimeSpan.Zero;

        return null;
    }
}

/// <summary>
/// Rolling an Account's key over, counted against the Account: every rollover writes an Audit Event
/// and an Account Key History row, so an Account alternating between two keys could otherwise fill
/// the audit channel at line rate (ADR 0049). Asked inside the rollover once the request has passed
/// every check, so a refused keyChange, which writes nothing, costs nothing.
/// </summary>
public sealed class KeyChangeRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    TimeProvider clock,
    ILogger<KeyChangeRateLimiter> logger)
    : AcmeRateLimiter(options, current => current.KeyChange, nameof(RateLimitingOptions.KeyChange), AccountSubject, clock, logger);

/// <summary>
/// A POST whose JWS does not verify, counted against the client address because there is no
/// Account to count it against — that is what failed to be established. Spent only on failure, so
/// a correct client never meets it however busy it is.
/// </summary>
public sealed class VerificationFailureRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    TimeProvider clock,
    ILogger<VerificationFailureRateLimiter> logger)
    : FailureRateLimiter(
        options,
        current => current.VerificationFailure,
        nameof(RateLimitingOptions.VerificationFailure),
        AddressSubject,
        clock,
        logger);

/// <summary>
/// A revocation request for a certificate this ACME Server holds no Issuance Record for, counted
/// against the client address: revokeCert may be signed with the certificate's own key, so a
/// caller needs no Account, and the refusal is an Audit Event (ADR 0004) that would otherwise be
/// mintable at line rate.
/// </summary>
public sealed class RevocationRefusalRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    TimeProvider clock,
    ILogger<RevocationRefusalRateLimiter> logger)
    : FailureRateLimiter(
        options,
        current => current.RevocationRefusal,
        nameof(RateLimitingOptions.RevocationRefusal),
        AddressSubject,
        clock,
        logger);
