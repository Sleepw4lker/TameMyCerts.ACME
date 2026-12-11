using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// The one way an Admin Event reaches the <c>TameMyCerts-ACME/Admin</c> channel: it decides
/// whether the event is due, holds every ACME Server to an hourly cap, and keeps a failed write from
/// reaching the operation that raised it (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// A condition is kept by its key (<see cref="AdminEvent.Condition"/>). Whoever detects it calls
/// <see cref="Raise"/> every time they find it present, each measurement or each refresh, and
/// <see cref="Clear"/> every time they find it absent; this class turns that stream into the events
/// an administrator reads:
/// </para>
/// <list type="bullet">
/// <item>A condition is written when it begins and when it clears, and nothing in between.</item>
/// <item>Raised with another event while it is active (a Warning that becomes an Error, say), it is written again: an escalation is news.</item>
/// <item>Still active after <see cref="RepeatInterval"/>, it is written again, so that an event rolled out of the channel or missed by a collector comes back: by its next <see cref="Raise"/>, or else by <see cref="FlushSuppressed"/>, which rewrites the event of its latest raise, so that a condition whose owner raises it only when something happens again is repeated all the same.</item>
/// <item>The state lives in memory, so after a restart a condition still present is written once more, at its first <see cref="Raise"/>.</item>
/// <item>A clear is written only when the condition's beginning was: nobody needs the end of something they never saw begin. It is exempt from the cap, as the summary is, since every clear answers a beginning already written; one the channel refuses is kept and written by <see cref="FlushSuppressed"/>, unless the condition is raised again first.</item>
/// </list>
/// <para>
/// One-off events that are not conditions, each about a certificate say, go through
/// <see cref="Occur"/>, which only the cap applies to; a budget of its own is the caller's.
/// </para>
/// <para>
/// At most <see cref="CapPerWindow"/> events are attempted in each <see cref="CapWindow"/>. Beyond
/// that, events are counted, and when the window ends one <see cref="AdminEvents.AdminEventsSuppressed"/>
/// event names how many were held back and which; it is not counted against the cap. Each event ID
/// and condition is counted once per window, however often it is raised or occurs again in it, so
/// that a caller retrying what was held back does not inflate the count. A condition
/// held back stays unwritten, so the next <see cref="Raise"/> after the window writes it. The summary
/// is written by the first call after the window ends, and <see cref="FlushSuppressed"/> is that call
/// when nothing else comes (a background work unit makes it every cycle).
/// </para>
/// <para>
/// A failed write never fails the operation, as for Audit Events: the failure goes to the Diagnostic
/// Log and <see cref="FailedWrites"/>, and the condition stays unwritten so that its next
/// <see cref="Raise"/> tries again, or its clear the next <see cref="FlushSuppressed"/>. The values
/// are constants recorded in ADR 0009, not settings.
/// </para>
/// <para>
/// A clock set back, by a snapshot restore or by hand, ends the cap's window and makes every
/// repeat due at the next call, rather than holding them until the clock catches up.
/// </para>
/// </remarks>
public sealed partial class AdminEventFloodControl
{
    /// <summary>How many Admin Events are attempted at most in one <see cref="CapWindow"/>.</summary>
    public const int CapPerWindow = 60;

    /// <summary>The span the cap counts over.</summary>
    public static readonly TimeSpan CapWindow = TimeSpan.FromHours(1);

    /// <summary>How long an active condition goes unwritten before it is written again.</summary>
    public static readonly TimeSpan RepeatInterval = TimeSpan.FromHours(24);

    private readonly IAdminEventSink _sink;
    private readonly TimeProvider _clock;
    private readonly ILogger<AdminEventFloodControl> _logger;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, ConditionState> _conditions = new(StringComparer.Ordinal);
    private readonly Dictionary<int, int> _suppressed = [];
    // The events held back in the current window, by event ID and condition, so that each is counted once in its
    // summary however often it is raised or occurs again before the window ends.
    private readonly HashSet<(int EventId, string Condition)> _heldBack = [];
    // The clears the channel refused, by condition, until a flush writes them or the condition is raised again.
    private readonly Dictionary<string, PendingClear> _pendingClears = new(StringComparer.Ordinal);
    private DateTimeOffset? _windowStart;
    private int _attemptedInWindow;
    private long _failedWrites;
    private string? _lastWriteFailure;

    /// <summary>Creates the flood control in front of the sink.</summary>
    public AdminEventFloodControl(IAdminEventSink sink, TimeProvider clock, ILogger<AdminEventFloodControl> logger)
    {
        _sink = sink;
        _clock = clock;
        _logger = logger;
    }

    /// <summary>How many writes the sink has refused since the ACME Server started.</summary>
    public long FailedWrites
    {
        get
        {
            lock (_lock)
            {
                return _failedWrites;
            }
        }
    }

    /// <summary>
    /// Why the last write the sink was handed failed, or null when it succeeded or none has been
    /// made: what the Readiness Report says of the Admin channel, alongside <see cref="FailedWrites"/>.
    /// </summary>
    public string? LastWriteFailure
    {
        get
        {
            lock (_lock)
            {
                return _lastWriteFailure;
            }
        }
    }

    /// <summary>
    /// Whether a condition is active: raised and not cleared since. True also when its event was
    /// held back or refused, because the condition itself is present.
    /// </summary>
    public bool IsActive(string condition)
    {
        lock (_lock)
        {
            return _conditions.ContainsKey(condition);
        }
    }

    /// <summary>
    /// Whether this event, raised for an active condition, is the one last written for it: by its
    /// own <see cref="Raise"/>, or by the repeat of <see cref="FlushSuppressed"/>, which writes the
    /// latest raise. An owner that counts occurrences between two events tells by it which ones an
    /// event has carried, the repeat's included, so that it counts none of them twice.
    /// </summary>
    public bool WasWritten(AdminEvent raised)
    {
        lock (_lock)
        {
            return _conditions.TryGetValue(raised.Condition, out ConditionState? state) && ReferenceEquals(state.LastWritten, raised);
        }
    }

    /// <summary>
    /// Reports a condition as present, with the event that describes it now. Written when the
    /// condition is new, when this event differs from the one last written for it, when the last
    /// one is <see cref="RepeatInterval"/> old, or when it has not been written yet.
    /// </summary>
    public AdminEventWriteOutcome Raise(AdminEvent beginning)
    {
        DateTimeOffset now = _clock.GetUtcNow();

        lock (_lock)
        {
            RollWindow(now);

            // Stryker disable once NullCoalescing: a condition is never both active and owed a clear (a raise ends the clear it is owed, a clear ends the condition), so trying either side first finds the same state
            ConditionState? state = _conditions.GetValueOrDefault(beginning.Condition)
                ?? (_pendingClears.Remove(beginning.Condition, out PendingClear? pending)
                    // Back before its clear was written: the beginning a collector saw is still open,
                    // so the next clear is owed whatever becomes of this raise.
                    ? new ConditionState(pending.Clearing.Id, null, pending.LastWrittenAt, beginning, null)
                    : null);

            if (state is { WrittenAt: DateTimeOffset writtenAt } && state.EventId == beginning.Id && !WorkSchedule.IsDue(writtenAt, now, RepeatInterval))
            {
                // The latest description is what a repeat by the flush carries.
                _conditions[beginning.Condition] = state with { Latest = beginning };

                return AdminEventWriteOutcome.NotDue;
            }

            return AttemptCondition(beginning, state, now);
        }
    }

    /// <summary>
    /// Reports a condition as absent, with the event that says it cleared. Written only when the
    /// condition was active and its beginning was written, whatever the cap; the condition is
    /// forgotten either way, and a clear the channel refuses is kept for <see cref="FlushSuppressed"/>.
    /// </summary>
    public AdminEventWriteOutcome Clear(AdminEvent clearing)
    {
        DateTimeOffset now = _clock.GetUtcNow();

        lock (_lock)
        {
            RollWindow(now);

            if (!_conditions.Remove(clearing.Condition, out ConditionState? state) || state.LastWrittenAt is not DateTimeOffset lastWrittenAt)
            {
                return AdminEventWriteOutcome.NotDue;
            }

            AdminEventWriteOutcome outcome = Write(clearing);

            if (outcome != AdminEventWriteOutcome.Written)
            {
                _pendingClears[clearing.Condition] = new PendingClear(clearing, lastWrittenAt);
            }

            return outcome;
        }
    }

    /// <summary>Writes an event that is not a condition, such as one per certificate, under the cap alone.</summary>
    public AdminEventWriteOutcome Occur(AdminEvent occurrence)
    {
        DateTimeOffset now = _clock.GetUtcNow();

        lock (_lock)
        {
            RollWindow(now);

            return Attempt(occurrence);
        }
    }

    /// <summary>
    /// Does what is owed when nothing else comes, which a background work unit asks for every
    /// cycle: ends the cap's window when it is over, writing its summary if anything was held back
    /// (every other call does that first as well); writes the clears the channel refused; and
    /// writes again every active condition whose last write is <see cref="RepeatInterval"/> old,
    /// with the event of its latest raise, under the cap.
    /// </summary>
    /// <returns>Whether anything was due, whatever became of its write.</returns>
    public bool FlushSuppressed()
    {
        DateTimeOffset now = _clock.GetUtcNow();

        lock (_lock)
        {
            bool due = RollWindow(now);

            foreach (PendingClear pending in _pendingClears.Values.ToList())
            {
                due = true;

                if (Write(pending.Clearing) == AdminEventWriteOutcome.Written)
                {
                    _pendingClears.Remove(pending.Clearing.Condition);
                }
            }

            foreach (ConditionState state in _conditions.Values.ToList())
            {
                // One held back in this window is counted already; the next window writes it.
                if (state.LastWrittenAt is DateTimeOffset lastWrittenAt && WorkSchedule.IsDue(lastWrittenAt, now, RepeatInterval) && !_heldBack.Contains((state.Latest.Id, state.Latest.Condition)))
                {
                    due = true;
                    AttemptCondition(state.Latest, state, now);
                }
            }

            return due;
        }
    }

    /// <summary>Attempts the event of a condition under the cap, and records what became of it.</summary>
    private AdminEventWriteOutcome AttemptCondition(AdminEvent adminEvent, ConditionState? state, DateTimeOffset now)
    {
        AdminEventWriteOutcome outcome = Attempt(adminEvent);

        bool written = outcome == AdminEventWriteOutcome.Written;

        _conditions[adminEvent.Condition] = written
            ? new ConditionState(adminEvent.Id, now, now, adminEvent, adminEvent)
            : new ConditionState(adminEvent.Id, null, state?.LastWrittenAt, adminEvent, state?.LastWritten);

        return outcome;
    }

    private bool RollWindow(DateTimeOffset now)
    {
        if (_windowStart is not DateTimeOffset start)
        {
            _windowStart = now;

            return false;
        }

        if (!WorkSchedule.IsDue(start, now, CapWindow))
        {
            return false;
        }

        bool summarised = _suppressed.Count > 0;

        if (summarised)
        {
            Write(AdminEvents.AdminEventsSuppressedEvent(start, start + CapWindow, _suppressed));
            _suppressed.Clear();
        }

        _heldBack.Clear();

        _windowStart = now;
        _attemptedInWindow = 0;

        return summarised;
    }

    private AdminEventWriteOutcome Attempt(AdminEvent adminEvent)
    {
        if (_attemptedInWindow >= CapPerWindow)
        {
            if (_suppressed.Count == 0)
            {
                // Every caller rolls the window first, which starts one when there is none.
                Log.CapReached(_logger, CapPerWindow, _windowStart!.Value + CapWindow);
            }

            if (_heldBack.Add((adminEvent.Id, adminEvent.Condition)))
            {
                _suppressed[adminEvent.Id] = _suppressed.GetValueOrDefault(adminEvent.Id) + 1;
            }

            return AdminEventWriteOutcome.Suppressed;
        }

        _attemptedInWindow++;

        return Write(adminEvent);
    }

    private AdminEventWriteOutcome Write(AdminEvent adminEvent)
    {
        try
        {
            _sink.Write(adminEvent);
            _lastWriteFailure = null;

            return AdminEventWriteOutcome.Written;
        }
        catch (Exception exception)
        {
            _failedWrites++;
            _lastWriteFailure = $"Admin Event {adminEvent.Id} {adminEvent.Name}: {exception.Message}";
            Log.WriteFailed(_logger, exception, adminEvent.Id, adminEvent.Name, adminEvent.Condition);

            return AdminEventWriteOutcome.Failed;
        }
    }

    /// <summary>What the flood control remembers of one active condition.</summary>
    /// <param name="EventId">The event last attempted for it.</param>
    /// <param name="WrittenAt">When that event was written; null when it was held back or refused, so that the next raise tries again.</param>
    /// <param name="LastWrittenAt">When any event of the condition was last written, or null when none was: what makes its clear worth writing, and what the flush's repeat counts from.</param>
    /// <param name="Latest">The event of its latest raise, which the flush's repeat writes.</param>
    /// <param name="LastWritten">The event last written for it, or null when none was since it was last active: what <see cref="WasWritten"/> answers by.</param>
    private sealed record ConditionState(int EventId, DateTimeOffset? WrittenAt, DateTimeOffset? LastWrittenAt, AdminEvent Latest, AdminEvent? LastWritten);

    /// <summary>A clear the channel refused, kept until a flush writes it or the condition is raised again.</summary>
    /// <param name="Clearing">The clear.</param>
    /// <param name="LastWrittenAt">When an event of the condition was last written, which a raise before the clear is written takes over.</param>
    private sealed record PendingClear(AdminEvent Clearing, DateTimeOffset LastWrittenAt);

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "Failed to write Admin Event {AdminEventId} {AdminEventName} for condition {Condition}. The operation that raised it is unaffected; the condition is tried again when it is next raised.")]
        public static partial void WriteFailed(ILogger logger, Exception exception, int adminEventId, string adminEventName, string condition);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "{Cap} Admin Events were written in the last hour, the most this ACME Server writes in one; further ones are counted until {WindowEnds} and summarised then in one Admin Event 6500.")]
        public static partial void CapReached(ILogger logger, int cap, DateTimeOffset windowEnds);
    }
}
