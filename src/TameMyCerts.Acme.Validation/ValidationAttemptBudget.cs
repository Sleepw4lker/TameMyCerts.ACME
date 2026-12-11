using System.Globalization;
using System.Net.Sockets;
using System.Security.Authentication;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The time one Validation attempt has, on one clock, and how the attempt ended: which limit cut it
/// off, if one did, and its Failure Class with what happened in fixed words.
/// </summary>
/// <remarks>
/// <para>
/// Created per attempt from the <see cref="TimeProvider"/> the validator is given and the caller's
/// token; it owns the attempt's deadline. A step with a limit of its own, a connection to one address
/// above all (ADR 0044), takes a token from <see cref="Step"/>, which runs on the same clock and is
/// cut off at the attempt's deadline if that comes first. Every limit of an attempt is a timer of
/// that one clock, so that a fake clock drives each of them in a test.
/// </para>
/// <para>
/// It also records how far the attempt got: the connection a Connection Target was reached over
/// (<see cref="Connection"/>), which layer the attempt went on to over it, and the zone whose Query
/// Targets it asked and whether one answered. <see cref="Classify"/> reads that to class an attempt
/// whose time ran out, and the exception to class one that failed: this is the one place an
/// exception becomes a Failure Class.
/// </para>
/// </remarks>
public sealed class ValidationAttemptBudget : IDisposable
{
    private readonly TimeProvider _clock;
    private readonly CancellationToken _caller;
    private readonly long _started;
    private readonly CancellationTokenSource _deadline;
    private readonly CancellationTokenSource _attempt;
    private readonly Lock _lock = new();
    private readonly List<CancellationTokenSource> _steps = [];
    private TimedStep? _lastTimed;
    private ValidationStep? _layer;
    private string? _zone;
    private bool _answered;
    private bool _disposed;

    /// <summary>Starts an attempt's budget.</summary>
    /// <param name="clock">The clock every limit of the attempt runs on.</param>
    /// <param name="limit">How long the attempt may take, or <see cref="Timeout.InfiniteTimeSpan"/> for no limit of its own.</param>
    /// <param name="cancellationToken">The caller's token, which cancels the attempt whatever its time.</param>
    public ValidationAttemptBudget(TimeProvider clock, TimeSpan limit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(clock);

        _clock = clock;
        _caller = cancellationToken;
        _started = clock.GetTimestamp();
        _deadline = new CancellationTokenSource(limit, clock);
        _attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _deadline.Token);
        Limit = limit;
    }

    /// <summary>How long the attempt may take.</summary>
    public TimeSpan Limit { get; }

    /// <summary>
    /// How long one connection to one address may take (<see cref="AddressFallback"/>): ten seconds,
    /// so that the attempt has room for two (ADR 0044).
    /// </summary>
    public TimeSpan ConnectLimit { get; init; } = AddressFallback.ConnectTimeout;

    /// <summary>The attempt's token: cancelled when the caller cancels or the attempt's time runs out.</summary>
    public CancellationToken Token => _attempt.Token;

    /// <summary>The connection the attempt reached a Connection Target over, as <see cref="AddressFallback"/> reports it.</summary>
    public ConnectionReport Connection { get; } = new();

    /// <summary>The zone whose Query Targets the attempt asked last; null when it asked none.</summary>
    internal string? Zone
    {
        get
        {
            lock (_lock)
            {
                return _zone;
            }
        }
    }

    /// <summary>
    /// A token for one step: cancelled when <paramref name="limit"/> has passed, or with the attempt,
    /// whichever comes first. A step whose limit reaches past what is left of the attempt is the
    /// attempt's own token, which already ends sooner.
    /// </summary>
    /// <param name="kind">What the step is.</param>
    /// <param name="limit">How long the step may take.</param>
    /// <returns>The token to do the step with.</returns>
    public CancellationToken Step(ValidationStep kind, TimeSpan limit)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (kind is not ValidationStep.Connect)
            {
                _layer = kind;
            }

            if (!EndsSooner(limit))
            {
                return _attempt.Token;
            }

            CancellationTokenSource timer = new(limit, _clock);
            var step = CancellationTokenSource.CreateLinkedTokenSource(_attempt.Token, timer.Token);
            // Stryker disable once Statement: disposing frees the timer and the link to the attempt's token early; nothing reads a step's token once the attempt is over, so no answer changes
            _steps.Add(timer);
            // Stryker disable once Statement: disposing frees the timer and the link to the attempt's token early; nothing reads a step's token once the attempt is over, so no answer changes
            _steps.Add(step);
            _lastTimed = new TimedStep(kind, limit, timer);

            return step.Token;
        }
    }

    /// <summary>
    /// How the attempt ended with <paramref name="exception"/>: which limit cut it off, if one did,
    /// and its Failure Class with what happened in fixed words.
    /// </summary>
    /// <remarks>
    /// Only a cancellation is read as a limit: the caller's, when the caller cancelled; else the
    /// attempt's, when its deadline passed; else the last step's, when that step's own limit passed;
    /// and otherwise the attempt's again, because the transport's own timeout stands for it. A
    /// cancellation cut off by a limit is classed by how far the attempt got. Any other exception is
    /// classed by the layer it reached: a connection's socket error, the TLS handshake, or what an
    /// <c>http-01</c> host or a Query Target answered.
    /// </remarks>
    /// <param name="exception">What the attempt ended with.</param>
    /// <returns>How it ended.</returns>
    public ValidationAttemptEnd Classify(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);

        lock (_lock)
        {
            if (exception is OperationCanceledException)
            {
                return CutOff();
            }

            return new ValidationAttemptEnd(ValidationAttemptCutOff.None, null, ClassOf(exception), Describe(exception));
        }
    }

    /// <summary>The attempt is asking the name servers of <paramref name="zone"/>, none of which has answered yet.</summary>
    internal void Asking(string zone)
    {
        lock (_lock)
        {
            _zone = zone;
            _answered = false;
        }
    }

    /// <summary>One of the name servers being asked answered.</summary>
    internal void Answered()
    {
        lock (_lock)
        {
            _answered = true;
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed)
            // Stryker disable once Block,Statement: disposing the token sources a second time does nothing
            {
                return;
            }

            _disposed = true;

            foreach (CancellationTokenSource step in _steps)
            // Stryker disable once Block,Statement: disposing frees the timer and the link to the attempt's token early; nothing reads a step's token once the attempt is over, so no answer changes
            {
                step.Dispose();
            }

            _attempt.Dispose();
            _deadline.Dispose();
        }
    }

    private static string Seconds(TimeSpan limit) => limit.TotalSeconds.ToString("0.##", CultureInfo.InvariantCulture);

    private bool EndsSooner(TimeSpan limit) =>
        Limit == Timeout.InfiniteTimeSpan || limit < Limit - _clock.GetElapsedTime(_started);

    private ValidationAttemptEnd CutOff()
    {
        if (_caller.IsCancellationRequested)
        {
            return new ValidationAttemptEnd(ValidationAttemptCutOff.Caller, null, ValidationAttemptClass.Other, "the attempt was cancelled");
        }

        if (!_deadline.IsCancellationRequested && _lastTimed is { Timer.IsCancellationRequested: true } step)
        {
            return new ValidationAttemptEnd(ValidationAttemptCutOff.Step, step.Kind, Reached(), $"timed out after {Seconds(step.Limit)} seconds");
        }

        return new ValidationAttemptEnd(ValidationAttemptCutOff.Attempt, null, Reached(), $"timed out after {Seconds(Limit)} seconds");
    }

    /// <summary>
    /// The class of an attempt whose time ran out, by how far it got: answered or not, once it was
    /// asking a zone's name servers; before any connection was tried, while resolving a name,
    /// neither; still connecting; or connected and waiting for what the connection was for.
    /// </summary>
    private ValidationAttemptClass Reached()
    {
        if (_zone is not null)
        {
            return _answered ? ValidationAttemptClass.DnsAnswer : ValidationAttemptClass.DnsNoAnswer;
        }

        return Connection switch
        {
            { Address: null } => ValidationAttemptClass.Other,
            { Connected: true } => Layer(),
            _ => ValidationAttemptClass.ConnectTimeout,
        };
    }

    /// <summary>The class of a failure once a connection was made: in the TLS handshake, or in what an <c>http-01</c> host answered.</summary>
    private ValidationAttemptClass Layer() => _layer switch
    {
        ValidationStep.TlsHandshake => ValidationAttemptClass.Tls,
        ValidationStep.HttpFetch => ValidationAttemptClass.HttpAnswer,
        _ => ValidationAttemptClass.Other,
    };

    private ValidationAttemptClass ClassOf(Exception exception) => exception switch
    {
        SocketException socket => ValidationAttemptClasses.Of(socket.SocketErrorCode),
        HttpRequestException { InnerException: SocketException socket } => ValidationAttemptClasses.Of(socket.SocketErrorCode),
        HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } => ValidationAttemptClass.Tls,
        HttpRequestException when Connection.Connected => Layer(),
        IOException => Layer(),
        AuthenticationException => ValidationAttemptClass.Tls,
        DnsQueryException query => ClassOf(query.Failure),
        _ => ValidationAttemptClass.Other,
    };

    /// <summary>
    /// The class of a query to a Query Target that got no usable answer: none at all, which is what
    /// a dropped packet looks like; a refused connection; or an answer that could not be read.
    /// </summary>
    private static ValidationAttemptClass ClassOf(DnsQueryFailure failure) => failure switch
    {
        DnsQueryFailure.Refused => ValidationAttemptClass.Refused,
        DnsQueryFailure.Unreadable => ValidationAttemptClass.DnsAnswer,
        DnsQueryFailure.NotQueryable => ValidationAttemptClass.Other,
        _ => ValidationAttemptClass.DnsNoAnswer,
    };

    private string Describe(Exception exception) => exception switch
    {
        SocketException socket => SocketFailure.Describe(socket),
        HttpRequestException http => Describe(http),
        IOException when _layer is ValidationStep.TlsHandshake => "the connection broke off during the TLS handshake",
        // Its wording is not passed on: what it says of the expected length is the size of what
        // may be a redirect's answer, which is not the client's to learn (ADR 0044).
        IOException => "the response ended before its body was complete, or its body could not be read",
        AuthenticationException => "the TLS handshake failed",
        DnsQueryException query => Describe(query.Failure),
        _ => "the attempt failed",
    };

    /// <summary>
    /// What a transport failure was, in fixed words: the connection's own, when the connect callback
    /// failed, or else the class the transport assigns it.
    /// </summary>
    private static string Describe(HttpRequestException exception) => exception switch
    {
        { InnerException: SocketException socket } => SocketFailure.Describe(socket),
        { HttpRequestError: HttpRequestError.ConnectionError } => "the connection failed",
        { HttpRequestError: HttpRequestError.SecureConnectionError } => "the TLS handshake failed",
        { HttpRequestError: HttpRequestError.ResponseEnded } => "the connection closed before the response was complete",
        { HttpRequestError: HttpRequestError.InvalidResponse or HttpRequestError.HttpProtocolError } => "the response is not valid HTTP",
        _ => "the request failed",
    };

    /// <summary>A failed DNS query in fixed words, as a clause with no final full stop.</summary>
    private static string Describe(DnsQueryFailure failure) => failure switch
    {
        DnsQueryFailure.Refused => "the DNS server refused the connection",
        DnsQueryFailure.TimedOut => "the DNS server did not answer in time",
        DnsQueryFailure.Unreadable => "the DNS server's answer could not be read",
        DnsQueryFailure.NotQueryable => "a name it leads to is not one a DNS query can ask for",
        _ => "the DNS server could not be reached",
    };

    /// <summary>A step with a timer of its own: what it was, its limit, and the timer.</summary>
    private sealed record TimedStep(ValidationStep Kind, TimeSpan Limit, CancellationTokenSource Timer);
}
