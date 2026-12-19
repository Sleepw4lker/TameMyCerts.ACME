using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The Validation engine: a pool of workers that attempt the Challenges that are due, from the
/// queue the database is (ADR 0005), and record each outcome on the Challenge and its Authorization
/// together.
/// </summary>
/// <remarks>
/// <para>
/// The engine runs in a loop of its own, never as part of the background cycle. It starts an
/// attempt whenever a worker is free and a Challenge is due, up to
/// <see cref="ValidationOptions.MaximumConcurrentAttempts"/> at once, and looks at the queue again
/// whenever an attempt ends, a client answers a Challenge (<see cref="ValidationWake"/>), the
/// earliest retry it found waiting falls due, or the interval passes. The interval is the backstop
/// for what other nodes of a farm write: a retry another node schedules is found at the next tick.
/// A Validation Target that does not answer holds up its own Challenge and one worker until its
/// transport deadline ends the attempt; a Challenge answered meanwhile waits for a free worker,
/// never for a batch to finish.
/// </para>
/// <para>
/// Workers go to Accounts in turns: the Account served longest ago goes first, an Account not yet
/// served before every Account that has been, and no Account holds more than
/// <see cref="ValidationOptions.MaximumConcurrentAttemptsPerAccount"/> workers at once. So neither
/// one Account's backlog nor the backlogs of many Accounts delay another Account's Challenge by
/// more than one turn of the Accounts with due work. The turns are kept in memory on each node,
/// as the wake is.
/// </para>
/// <para>
/// An attempt that fails while the retry schedule has a delay left leaves the Challenge processing
/// with no error, due again after that delay. The last failure attaches its error and fails the
/// Authorization at once — the attempted Challenge exhausting its retries is the answer, and no
/// other Challenge is waited for.
/// </para>
/// <para>
/// A validator that throws is a failed attempt, not a stuck queue: the Challenge is recorded as
/// attempted and moves on through its schedule, so one broken host cannot hold every other
/// Challenge behind it. Each attempt has a scope, and so a database context, of its own, and a
/// correlation identifier of its own, and saves, audits and logs inside them. Either failure is a
/// defect, and is reported to the Admin channel as one (<see cref="UnhandledExceptionReporter"/>).
/// </para>
/// <para>
/// Only the terminal failure of an Authorization is an Audit Event (ADR 0009). Individual
/// attempts are not: per-attempt failures are dominated by client misconfiguration and would
/// bury everything that matters. The outcome of each Challenge is in the Diagnostic Log, correlated.
/// The terminal failures and the successes of each Account and Identifier also go to the
/// <see cref="ClientFailureMonitor"/>, which raises an Admin Event when they fail as many times in a
/// row as the deployment's threshold says: once, by default (ADR 0125).
/// </para>
/// <para>
/// Every attempt, a retry included, is counted by the egress aggregator
/// (<see cref="ValidationEgressMonitor"/>), which tells a broken way out of this host from a client
/// host that does not answer by counting across Accounts and networks, and writes each attempt and
/// its class (<see cref="ValidationAttemptClass"/>) to the Diagnostic Log at Information.
/// </para>
/// </remarks>
public sealed partial class ValidationPool(
    IServiceScopeFactory scopes,
    IOptionsMonitor<ValidationOptions> options,
    TimeProvider clock,
    ValidationWake wake,
    IAuditSink audit,
    IFailedValidationCounter failures,
    ValidationEngineMonitor monitor,
    CorrelationContext correlation,
    ValidationEgressMonitor egress,
    UnhandledExceptionReporter unhandled,
    ClientFailureMonitor clientFailures,
    DatabaseBusyMonitor databaseBusy,
    ILogger<ValidationPool> logger)
{
    /// <summary>
    /// How long a node's claim on a Challenge holds (ADR 0005): four times the longest transport
    /// deadline of an attempt, 30 seconds, which leaves room for the attempt's reads and save and
    /// for the clocks of farm nodes that disagree by a little. An attempt gives its claim up when it
    /// ends; this bound matters only for a node that stops for good mid-attempt.
    /// </summary>
    public static readonly TimeSpan ClaimDuration = TimeSpan.FromMinutes(2);

    /// <summary>
    /// Attempts Challenges as they fall due until <paramref name="stoppingToken"/> is cancelled:
    /// at once, then whenever an attempt ends, a Challenge is answered, the earliest Challenge not
    /// due at the last look falls due, or <paramref name="interval"/> passes.
    /// </summary>
    /// <remarks>
    /// A stop request starts no further attempt and reaches the attempts that run; the loop ends
    /// once they have.
    /// </remarks>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public async Task RunAsync(TimeSpan interval, CancellationToken stoppingToken)
    {
        using PeriodicTimer timer = new(interval, clock);

        // Rings the same bell when the next retry falls due; each look sets it again.
        using ITimer due = clock.CreateTimer(static state => ((ValidationWake)state!).Wake(), wake, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        Task ticking = TickAsync(timer, stoppingToken);

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await new Dispatch(this, due).RunAsync(stoppingToken).ConfigureAwait(false);
        }
        finally
        // Stryker disable once Block: the stop request that ends the dispatch ends the ticking as well; only a tick that races the stop request could find its timer disposed, which no test can arrange
        {
            // Stryker disable once Statement: the stop request that ends the dispatch ends the ticking as well; only a tick that races the stop request could find its timer disposed, which no test can arrange
            await ticking.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    /// <summary>
    /// Attempts every Challenge that is due, each at most once, under the same rules as
    /// <see cref="RunAsync"/>, and returns once every attempt has ended.
    /// </summary>
    /// <remarks>
    /// The engine is exposed this way so that a test can drive it to completion instead of waiting
    /// on a timer, as the background cycle is (<see cref="IBackgroundCycle"/>).
    /// </remarks>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public Task RunOnceAsync(CancellationToken cancellationToken) => new Dispatch(this, nextDue: null).RunAsync(cancellationToken);

    /// <summary>The interval rings the same bell as an answered Challenge: a look at the queue.</summary>
    private async Task TickAsync(PeriodicTimer timer, CancellationToken stoppingToken)
    {
        while (true)
        {
            // The timer is disposed only after this has ended, so a tick that returns is a tick.
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false);
            wake.Wake();
        }
    }

    /// <summary>
    /// One attempt, under a correlation identifier of its own; true when it ran to its end. One
    /// attempt failing is logged and does not take the others down; a stop request is not a failure.
    /// </summary>
    private async Task<bool> AttemptAsync(string id, IReadOnlyList<TimeSpan> retryDelays, CancellationToken cancellationToken)
    {
        using IDisposable scope = correlation.Begin(CorrelationContext.NewIdentifier());

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await AttemptDueAsync(id, retryDelays, cancellationToken).ConfigureAwait(false);

            return true;
        }
        // Stryker disable once Block: without the block the method returns its type's default, false, which is what the block returns
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Stryker disable once Boolean: only a stopped run sees this, and it ends without acting on what its attempts returned
            return false;
        }
        catch (Exception exception)
        {
            LogAttemptFailed(logger, exception, id);
            ReportDefect(exception);

            return false;
        }
    }

    /// <summary>
    /// A failure nothing handled is a defect and Admin Event 6590 (ADR 0009). A database that could
    /// not be reached is not one, and is left to the capacity monitor's Admin Event 6201; nor is a
    /// busy database, which is counted towards Admin Event 6206 instead, as on the request path
    /// (ADR 0119).
    /// </summary>
    private void ReportDefect(Exception exception)
    {
        if (!DatabaseFailure.IsUnreachable(exception) && !databaseBusy.Record(exception))
        {
            unhandled.Report(exception, UnhandledExceptionReporter.ValidationOperation, correlation.Current);
        }
    }

    private ValidationOptions CurrentOptions => options.CurrentValue;

    private DateTime UtcNow => clock.GetUtcNow().UtcDateTime;

    /// <summary>
    /// How long until <paramref name="dueAt"/>, on the clock as it reads now, rounded up to a whole
    /// millisecond, the resolution of the timer, so that it never rings before; nothing once it has passed.
    /// </summary>
    private TimeSpan Until(DateTime dueAt) =>
        TimeSpan.FromMilliseconds(Math.Ceiling(Math.Max((dueAt - UtcNow).TotalMilliseconds, 0)));

    /// <summary>Finding when the next retry falls due failed; the queue itself was read, so this is no queue failure.</summary>
    private void LogNextDueFailed(Exception exception) => LogNextDueFailed(logger, exception);

    private Task WaitForWakeAsync(CancellationToken cancellationToken) => wake.WaitAsync(cancellationToken);

    private IServiceScope CreateScope() => scopes.CreateScope();

    private void QueueRead() => monitor.QueueRead();

    /// <summary>A queue that cannot be read is logged, and recorded for the background cycle to judge how long it lasts.</summary>
    private void LogQueueFailed(Exception exception)
    {
        LogQueueFailed(logger, exception);
        monitor.QueueReadFailed(clock.GetUtcNow(), exception.Message);
    }

    /// <summary>
    /// One run of the engine: which attempts run, whose they are, and whose turn is next. A run
    /// owns all of it. The loop has a timer for the next retry to fall due; a single pass has none.
    /// </summary>
    private sealed class Dispatch(ValidationPool pool, ITimer? nextDue)
    {
        private readonly bool _loop = nextDue is not null;

        // Each running attempt, with the Challenge and the Account it is for.
        private readonly Dictionary<Task<bool>, (string ChallengeId, string AccountId)> _running = [];
        private readonly Dictionary<string, int> _workersByAccount = new(StringComparer.Ordinal);
        private readonly Dictionary<string, long> _lastServed = new(StringComparer.Ordinal);

        // In the loop, the Challenges being attempted. In a single pass, every Challenge attempted
        // so far, so that none is attempted twice however soon it falls due again.
        private readonly HashSet<string> _taken = new(StringComparer.Ordinal);

        // In the loop, the Challenges whose attempt failed before it could record anything. They
        // are still due, and are taken again at the next wake or tick rather than at once, so that
        // a fault that fails every attempt, a full database say, does not spin the loop.
        private readonly HashSet<string> _held = new(StringComparer.Ordinal);
        private long _turns;
        private Task? _woken;

        public async Task RunAsync(CancellationToken cancellationToken)
        {
            try
            {
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    await StartDueAsync(cancellationToken).ConfigureAwait(false);

                    if (!_loop && _running.Count is 0)
                    {
                        return;
                    }

                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    await Task.WhenAny(Waits(cancellationToken)).ConfigureAwait(false);

                    if (_woken is { IsCompleted: true })
                    {
                        // Stryker disable once Boolean,Statement: no synchronization context here, so ConfigureAwait(true) is equivalent; a wake the stop request ended is thrown at the top of the loop anyway
                        await _woken.ConfigureAwait(false);
                        _woken = null;
                        _taken.ExceptWith(_held);
                        _held.Clear();
                    }

                    Release();
                }
            }
            finally
            {
                // A stop request reaches the attempts that run; the engine stops once they have
                // ended, so that none is cut off between its probe and its save.
                // An attempt never throws, so neither does this.
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                await Task.WhenAll(_running.Keys).ConfigureAwait(false);
            }
        }

        /// <summary>What ends the wait for the next look: an attempt ending, and in the loop a wake as well.</summary>
        private List<Task> Waits(CancellationToken cancellationToken)
        {
            List<Task> waits = [.. _running.Keys];

            if (_loop)
            {
                // Stays armed until it fires, so that a wake is never armed twice nor lost.
                _woken ??= pool.WaitForWakeAsync(cancellationToken);
                waits.Add(_woken);
            }

            return waits;
        }

        /// <summary>
        /// Starts attempts while a worker is free: each for the Account whose turn it is, on that
        /// Account's Challenge that has waited longest. A queue that cannot be read is logged, and
        /// read again at the next look; once stopping, whatever ended the read ends the run.
        /// In the loop, then sets the timer for when the next Challenge not due yet falls due, or
        /// stops it when none waits. With no worker free there is no look and the timer is left as
        /// it is: the end of an attempt starts the next look, and a timer that rings early only
        /// starts one more.
        /// </summary>
        private async Task StartDueAsync(CancellationToken cancellationToken)
        {
            ValidationOptions current = pool.CurrentOptions;
            int free = current.MaximumConcurrentAttempts - _running.Count;

            if (free <= 0)
            {
                return;
            }

            try
            {
                // Validated at startup and again on every reload by the options pipeline, so this
                // does not fail in a deployment. If it ever did, a loud failure beats quietly
                // retrying nothing.
                IReadOnlyList<TimeSpan> retryDelays = ValidationOptions.ParseRetryDelays(current.RetryDelays);

                DateTime now = pool.UtcNow;
                using IServiceScope scope = pool.CreateScope();
                ChallengeStore queue = scope.ServiceProvider.GetRequiredService<ChallengeStore>();

                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                IReadOnlyList<DueAccount> due = await queue.DueAccountsAsync(now, cancellationToken).ConfigureAwait(false);
                pool.QueueRead();

                // An Account with nothing due gives up its place: once it has work again, it queues
                // as an Account not yet served, by how long that work has waited.
                HashSet<string> dueAccounts = [.. due.Select(account => account.AccountId)];
                _lastServed.Keys.Where(accountId => !dueAccounts.Contains(accountId)).ToList().ForEach(accountId => _lastServed.Remove(accountId));

                Queue<DueAccount> turns = new(due
                    .OrderBy(account => _lastServed.GetValueOrDefault(account.AccountId))
                    .ThenBy(account => account.OldestDueAtUtc)
                    .ThenBy(account => account.AccountId, StringComparer.Ordinal));

                while (free > 0 && turns.TryDequeue(out DueAccount? account))
                {
                    if (_workersByAccount.GetValueOrDefault(account.AccountId) >= current.MaximumConcurrentAttemptsPerAccount)
                    {
                        continue;
                    }

                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    string? id = await queue.NextDueAsync(account.AccountId, now, _taken, cancellationToken).ConfigureAwait(false);

                    if (id is null)
                    {
                        continue;
                    }

                    Start(id, account.AccountId, retryDelays, cancellationToken);
                    free--;
                    turns.Enqueue(account);
                }

                if (nextDue is not null)
                {
                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    await SetNextDueAsync(nextDue, queue, now, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
            {
                pool.LogQueueFailed(exception);
            }
        }

        /// <summary>
        /// Sets the timer for when the next Challenge not due at <paramref name="now"/> falls due,
        /// or stops it when none waits. The queue itself was read, so a failure here is not a queue
        /// that cannot be read: it is logged on its own, the timer is left as it was, and the
        /// interval still finds the retry.
        /// </summary>
        private async Task SetNextDueAsync(ITimer timer, ChallengeStore queue, DateTime now, CancellationToken cancellationToken)
        {
            try
            {
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                DateTime? next = await queue.NextDueAtAsync(now, cancellationToken).ConfigureAwait(false);
                timer.Change(next is DateTime dueAt ? pool.Until(dueAt) : Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            }
            catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
            {
                pool.LogNextDueFailed(exception);
            }
        }

        private void Start(string id, string accountId, IReadOnlyList<TimeSpan> retryDelays, CancellationToken cancellationToken)
        {
            _taken.Add(id);
            _workersByAccount[accountId] = _workersByAccount.GetValueOrDefault(accountId) + 1;
            _lastServed[accountId] = ++_turns;

            // On a thread of its own, so that an attempt never runs on the loop that dispatches it.
            _running.Add(Task.Run(() => pool.AttemptAsync(id, retryDelays, cancellationToken), CancellationToken.None), (id, accountId));
        }

        /// <summary>Frees the workers of the attempts that have ended.</summary>
        private void Release()
        {
            foreach ((Task<bool> ended, (string challengeId, string accountId)) in _running.Where(running => running.Key.IsCompleted).ToList())
            {
                _running.Remove(ended);

                if (--_workersByAccount[accountId] is 0)
                {
                    // Stryker disable once Statement: an Account's workers are read with GetValueOrDefault, so an entry left at zero reads as the absent one; removing it only keeps the map small
                    _workersByAccount.Remove(accountId);
                }

                if (!_loop)
                {
                    continue;
                }

                if (ended.Result)
                {
                    _taken.Remove(challengeId);
                }
                else
                {
                    _held.Add(challengeId);
                }
            }
        }
    }

    /// <summary>
    /// One attempt in a scope, and so a database context, of its own: the context is not thread-safe,
    /// and the attempts overlap. The Challenge is claimed first, because the queue read is only a
    /// list of what was due, and another node may have claimed or settled it since; of the nodes
    /// that find it due, only the one whose claim wins probes it (ADR 0005). An attempt that saves
    /// no outcome gives the claim back, so that the Challenge is queued again at once.
    /// </summary>
    private async Task AttemptDueAsync(string id, IReadOnlyList<TimeSpan> retryDelays, CancellationToken cancellationToken)
    {
        using IServiceScope scope = CreateScope();
        ChallengeStore challenges = scope.ServiceProvider.GetRequiredService<ChallengeStore>();
        DateTime now = UtcNow;
        DateTime claimedUntil = now + ClaimDuration;

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        if (!await challenges.ClaimAsync(id, now, claimedUntil, cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        bool saved = false;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            saved = await AttemptClaimedAsync(scope, challenges, id, now, retryDelays, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (!saved)
            {
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                await ReleaseAsync(challenges, id, claimedUntil).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Gives a claim back after an attempt that saved nothing, a stopped one included, which is why
    /// no stop request ends it. A claim that cannot be given back is left to expire.
    /// </summary>
    private async Task ReleaseAsync(ChallengeStore challenges, string id, DateTime claimedUntil)
    {
        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await challenges.ReleaseAsync(id, claimedUntil, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            LogReleaseFailed(logger, exception, id);
        }
    }

    /// <summary>
    /// The attempt on a Challenge this node has claimed: read again, probed, and its outcome saved.
    /// True once the outcome is saved, which ends the claim with it.
    /// </summary>
    private async Task<bool> AttemptClaimedAsync(
        IServiceScope scope,
        ChallengeStore challenges,
        string id,
        DateTime now,
        IReadOnlyList<TimeSpan> retryDelays,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        Challenge? challenge = await challenges.FindDueAsync(id, now, cancellationToken).ConfigureAwait(false);

        if (challenge is null)
        {
            return false;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        (bool authorizationFailed, Exception? cause, bool targetRefused) = await AttemptAsync(
            challenge,
            scope.ServiceProvider.GetRequiredService<ChallengeOffering>(),
            retryDelays,
            cancellationToken).ConfigureAwait(false);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        if (!await challenges.TrySaveAttemptAsync(challenge, cancellationToken).ConfigureAwait(false))
        {
            LogChangedByAnotherNode(logger, challenge.Id);

            return false;
        }

        if (authorizationFailed)
        {
            // After the save, so that of two Challenges settling one Authorization only the one whose
            // outcome stands is counted, as only that one is audited (ADR 0049).
            failures.Count(challenge.Authorization.AccountId, challenge.Authorization.Identifier);
            audit.Write(AuditEvents.AuthorizationFailedEvent(
                AuditEnvelope.ForAccount(correlation.Current, challenge.Authorization.Account.Thumbprint, challenge.Authorization.Account.Id),
                challenge.AuthorizationId,
                challenge.Authorization.Identifier,
                challenge.Type,
                challenge.Error!));
            clientFailures.ValidationFailed(
                challenge.Authorization.AccountId,
                challenge.Authorization.Account.Thumbprint,
                challenge.Authorization.Identifier,
                challenge.Type,
                challenge.Error!,
                targetRefused,
                correlation.Current);
        }
        else if (challenge.Status is ChallengeStatus.Valid)
        {
            clientFailures.ValidationSucceeded(challenge.Authorization.AccountId, challenge.Authorization.Identifier, correlation.Current);
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await LogOutcomeAsync(challenge, scope.ServiceProvider.GetRequiredService<OrderStore>(), authorizationFailed, cause, cancellationToken)
            .ConfigureAwait(false);

        return true;
    }

    /// <summary>
    /// Attempts the Challenge; returns whether this attempt failed its Authorization for good, what
    /// the validator caught on the way to its error, for the Diagnostic Log, and whether the address
    /// policy refused the Validation Target.
    /// </summary>
    private async Task<(bool AuthorizationFailed, Exception? Cause, bool TargetRefused)> AttemptAsync(
        Challenge challenge,
        ChallengeOffering offering,
        IReadOnlyList<TimeSpan> retryDelays,
        CancellationToken cancellationToken)
    {
        Authorization authorization = challenge.Authorization;
        DateTime now = UtcNow;
        AuthorizationStatus authorizationStatus = authorization.StatusAt(now);

        // Nothing an attempt could find out would change the Authorization any more, so the
        // Challenge leaves the queue without being attempted for nothing. Under an Authorization
        // another Challenge already proved, it goes back to merely offered — a client that reads
        // the authorization body must find a valid status and no error there. Under one that can
        // never become valid, it fails with the reason.
        if (authorizationStatus is AuthorizationStatus.Valid)
        {
            challenge.Withdraw();

            // Stryker disable once Boolean: whether the target was refused is read only when the Authorization failed for good, which this is not; that first false is pinned by the tests of this path
            return (false, null, false);
        }

        if (authorizationStatus is not AuthorizationStatus.Pending)
        {
            challenge.Fail(new ChallengeError(
                AcmeProblemTypes.Unauthorized,
                $"The Authorization was {authorizationStatus.ToWireName()} before this Challenge was attempted."));

            // Stryker disable once Boolean: whether the target was refused is read only when the Authorization failed for good, which this is not; that first false is pinned by the tests of this path
            return (false, null, false);
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        ChallengeValidationOutcome outcome = await ValidateAsync(challenge, offering, cancellationToken).ConfigureAwait(false);

        egress.Record(new ValidationAttemptRecord(
            challenge.Id,
            challenge.Type,
            authorization.AccountId,
            authorization.Id,
            authorization.IdentifierValue,
            outcome,
            correlation.Current));

        authorization.RecordAttempt(challenge, outcome.Error, UtcNow, retryDelays, outcome.ValidUntilUtc);

        return (authorization.Status is AuthorizationStatus.Invalid, outcome.Cause, outcome.TargetRefused);
    }

    private async Task<ChallengeValidationOutcome> ValidateAsync(Challenge challenge, ChallengeOffering offering, CancellationToken cancellationToken)
    {
        try
        {
            ChallengeValidationRequest request = new(
                challenge.Authorization.Identifier,
                challenge.Token,
                KeyAuthorization.For(challenge.Token, challenge.Authorization.Account.Thumbprint),
                challenge.Authorization.AccountId,
                challenge.FailedAttempts);

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await offering.ValidatorFor(challenge.Type)
                .ValidateAsync(request, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            LogValidatorFailed(logger, exception, challenge.Id);
            ReportDefect(exception);

            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.ServerInternal,
                "The ACME Server failed while attempting this Challenge. Its Diagnostic Log has the details.");
        }
    }

    /// <summary>
    /// Says how an attempt ended, once it is saved: a Challenge that proved control, and the Orders
    /// it made ready; or an Authorization that failed for good, with what the validator caught on the
    /// way to the error: the error itself has fixed words (ADR 0086). Attempts that will be retried
    /// say nothing here.
    /// </summary>
    private async Task LogOutcomeAsync(
        Challenge challenge,
        OrderStore orders,
        bool authorizationFailed,
        Exception? cause,
        CancellationToken cancellationToken)
    {
        Authorization authorization = challenge.Authorization;

        if (authorizationFailed)
        {
            LogChallengeInvalid(
                logger,
                challenge.Id,
                challenge.Type,
                authorization.IdentifierValue,
                authorization.AccountId,
                challenge.Error!.Type,
                challenge.Error.Detail,
                cause);

            // Stryker disable once Statement: an Authorization that failed for good leaves no valid Challenge, so the check below returns anyway
            return;
        }

        if (challenge.Status is not ChallengeStatus.Valid)
        {
            return;
        }

        LogChallengeValid(logger, challenge.Id, challenge.Type, authorization.IdentifierValue, authorization.AccountId);

        // Asked only when the line would be written: the question costs a query.
        if (!logger.IsEnabled(LogLevel.Information))
        {
            return;
        }

        DateTime now = UtcNow;

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<Order> pending = await orders.PendingHoldingAsync(authorization.Id, cancellationToken).ConfigureAwait(false);

        foreach (Order order in pending)
        {
            if (order.StatusAt(now) is OrderStatus.Ready)
            {
                // Stryker disable once String: an Order holding this Authorization has its Identifier, so the fallback is never used
                string identifiers = Identifier.Describe(order.Identifiers, "no identifier");
                LogOrderReady(logger, order.Id, order.AccountId, identifiers);
            }
        }
    }

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Challenge {ChallengeId} ({ChallengeType}) proved control of {Identifier} for Account {AccountId}; its Authorization is valid.")]
    private static partial void LogChallengeValid(ILogger logger, string challengeId, string challengeType, string identifier, string accountId);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Challenge {ChallengeId} ({ChallengeType}) did not prove control of {Identifier} for Account {AccountId}; its Authorization is invalid. {ProblemType}: {Detail}")]
    private static partial void LogChallengeInvalid(
        ILogger logger,
        string challengeId,
        string challengeType,
        string identifier,
        string accountId,
        string problemType,
        string detail,
        Exception? cause);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Order {OrderId} of Account {AccountId} for {Identifiers} is ready: every Authorization is valid, and it can be finalized.")]
    private static partial void LogOrderReady(ILogger logger, string orderId, string accountId, string identifiers);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Challenge {ChallengeId} was changed by another node while it was being attempted here; that outcome stands.")]
    private static partial void LogChangedByAnotherNode(ILogger logger, string challengeId);

    [LoggerMessage(Level = LogLevel.Error, Message = "Attempting Challenge {ChallengeId} failed; the other attempts went on.")]
    private static partial void LogAttemptFailed(ILogger logger, Exception exception, string challengeId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Giving back the claim on Challenge {ChallengeId} failed; it is attempted again once the claim expires.")]
    private static partial void LogReleaseFailed(ILogger logger, Exception exception, string challengeId);

    [LoggerMessage(Level = LogLevel.Error, Message = "Reading the Validation queue failed; it is read again at the next look.")]
    private static partial void LogQueueFailed(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Reading when the next retry falls due failed; retries are looked for at the next look at the Validation queue.")]
    private static partial void LogNextDueFailed(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, Message = "Validating Challenge {ChallengeId} failed unexpectedly.")]
    private static partial void LogValidatorFailed(ILogger logger, Exception exception, string challengeId);
}
