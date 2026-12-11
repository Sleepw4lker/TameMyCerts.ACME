using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// The conditions of one raising and clearing event pair, by key: when each began, how often it
/// occurred, whether it is raised, and when time alone ends it (ADR 0009). Created by
/// <see cref="AdminConditionTrackers.Track"/>; everything it raises or clears is written through
/// <see cref="AdminEventFloodControl"/>.
/// </summary>
/// <remarks>
/// <para>
/// A producer reports facts: <see cref="Occurred"/> when something happened now,
/// <see cref="Present"/> when it measured the condition present, <see cref="Absent"/> when it measured
/// it absent, or <see cref="Measured"/> with every condition a measurement of the whole tracker found.
/// With each fact it says how to describe the condition's events: the raising description
/// returns null while the condition does not hold, below a count of the producer's own say, and an
/// event once it does; the clearing description is what time ends it with. The tracker builds every
/// envelope, so that the condition key and <c>Since</c> are its own.
/// </para>
/// <para>
/// A condition is cleared only when it was raised, and forgotten when it ends, so that the next
/// occurrence begins it afresh. Its events carry the key in the spelling it was first reported in.
/// </para>
/// </remarks>
public sealed class AdminConditionTracker
{
    private readonly AdminConditionTrackers _module;
    private readonly AdminConditionPolicy _policy;
    private readonly StringComparer _keys;
    private readonly HashSet<int> _raisingIds;
    private readonly Dictionary<string, Episode> _episodes;
    private readonly Dictionary<string, Dictionary<string, Episode>> _scopes;
    private DateTimeOffset? _lastForgetPass;
    private long _sequence;
    private List<string> _measured = [];

    internal AdminConditionTracker(
        AdminConditionTrackers module,
        AdminConditionPolicy policy,
        StringComparer keys,
        AdminEventDefinition clearing,
        IReadOnlyList<AdminEventDefinition> raising)
    {
        _module = module;
        _policy = policy;
        _keys = keys;
        _raisingIds = [.. raising.Select(definition => definition.Id)];
        _episodes = new Dictionary<string, Episode>(keys);
        _scopes = new Dictionary<string, Dictionary<string, Episode>>(keys);
        Clearing = clearing;
        Raising = raising;
    }

    /// <summary>
    /// Raised under <see cref="AdminConditionPolicy.ForgetAfter"/> once a tick has forgotten conditions
    /// of a scope, with the scope, after the last of them: what a producer that counts across a scope
    /// measures again then.
    /// </summary>
    public event Action<string>? ScopeForgotten;

    /// <summary>The event that clears every condition of this tracker, as <see cref="AdminEvents.ClearingOf"/> pairs it.</summary>
    public AdminEventDefinition Clearing { get; }

    /// <summary>The events that begin or escalate this tracker's conditions.</summary>
    public IReadOnlyList<AdminEventDefinition> Raising { get; }

    /// <summary>
    /// The keys of the conditions known now, raised or not, each in the spelling it was first
    /// reported in, in no particular order.
    /// </summary>
    public IReadOnlyList<string> Conditions
    {
        get
        {
            lock (_module.Lock)
            {
                return [.. _episodes.Keys];
            }
        }
    }

    /// <summary>
    /// Reports that the condition occurred now: counts it, and raises the condition when the policy
    /// and the raising description say it holds.
    /// </summary>
    /// <param name="fact">The condition, and what to keep of this occurrence.</param>
    /// <param name="raising">Describes the condition's event now, or returns null while it does not hold.</param>
    /// <param name="clearing">Describes the event that clears the condition when time ends it.</param>
    /// <returns>The condition as it stands after the occurrence.</returns>
    /// <exception cref="ArgumentException">A description names an event this tracker does not raise or clear with.</exception>
    public AdminConditionEpisode Occurred(
        AdminConditionFact fact,
        Func<AdminConditionEpisode, AdminConditionEvent?> raising,
        Func<AdminConditionEpisode, AdminConditionEvent> clearing) =>
        Report(fact, occurred: true, raising, clearing);

    /// <summary>
    /// Reports that a measurement found the condition present now: raises it when the raising
    /// description says it holds. Its first finding is when it began.
    /// </summary>
    /// <param name="fact">The condition.</param>
    /// <param name="raising">Describes the condition's event now, or returns null while it does not hold.</param>
    /// <param name="clearing">Describes the event that clears the condition when time ends it.</param>
    /// <returns>The condition as it stands after the finding.</returns>
    /// <exception cref="ArgumentException">A description names an event this tracker does not raise or clear with.</exception>
    public AdminConditionEpisode Present(
        AdminConditionFact fact,
        Func<AdminConditionEpisode, AdminConditionEvent?> raising,
        Func<AdminConditionEpisode, AdminConditionEvent> clearing) =>
        Report(fact, occurred: false, raising, clearing);

    /// <summary>
    /// Reports a measurement of every condition of the tracker at once: each one found is reported
    /// present, in the order found, and then each one the last measurement found and this one did
    /// not is reported absent, in the order the last measurement found them, with the clearing
    /// description of its last finding. A tracker measured so is reported to by this alone.
    /// </summary>
    /// <param name="found">Every condition the measurement found present; a condition found twice keeps the last finding, in the place of the first.</param>
    /// <exception cref="ArgumentException">A description names an event this tracker does not raise or clear with.</exception>
    public void Measured(IEnumerable<AdminConditionFound> found)
    {
        ArgumentNullException.ThrowIfNull(found);

        Dictionary<string, AdminConditionFound> present = new(_keys);

        foreach (AdminConditionFound finding in found)
        {
            present[finding.Fact.Condition] = finding;
        }

        lock (_module.Lock)
        {
            foreach (AdminConditionFound finding in present.Values)
            {
                Present(finding.Fact, finding.Raising, finding.Clearing);
            }

            foreach (string gone in _measured.Where(condition => !present.ContainsKey(condition) && _episodes.ContainsKey(condition)))
            {
                Episode episode = _episodes[gone];
                End(episode, episode.Clearing);
            }

            _measured = [.. present.Keys];
        }
    }

    /// <summary>
    /// Reports that a measurement found the condition absent: clears it if it was raised, and forgets
    /// it either way. Nothing is written for a condition that is not known.
    /// </summary>
    /// <param name="condition">The condition's key.</param>
    /// <param name="clearing">Describes the event that clears it.</param>
    /// <exception cref="ArgumentException">The description names an event other than <see cref="Clearing"/>.</exception>
    public void Absent(string condition, Func<AdminConditionEpisode, AdminConditionEvent> clearing)
    {
        ArgumentNullException.ThrowIfNull(clearing);

        lock (_module.Lock)
        {
            if (_episodes.TryGetValue(condition, out Episode? episode))
            {
                End(episode, clearing);
            }
        }
    }

    /// <summary>
    /// Reports every condition of a scope absent at once, in the order they began, as when what the
    /// scope is about is gone: clears each one that was raised, and forgets them all.
    /// </summary>
    /// <param name="scope">The scope (<see cref="AdminConditionFact.Scope"/>).</param>
    /// <param name="clearing">Describes the event that clears each of them.</param>
    /// <exception cref="ArgumentException">The description names an event other than <see cref="Clearing"/>.</exception>
    public void AbsentScope(string scope, Func<AdminConditionEpisode, AdminConditionEvent> clearing)
    {
        ArgumentNullException.ThrowIfNull(clearing);

        lock (_module.Lock)
        {
            if (!_scopes.TryGetValue(scope, out Dictionary<string, Episode>? episodes))
            {
                return;
            }

            foreach (Episode episode in episodes.Values.ToList())
            {
                End(episode, clearing);
            }
        }
    }

    /// <summary>The conditions of a scope known now, raised or not, in the order they began.</summary>
    /// <param name="scope">The scope (<see cref="AdminConditionFact.Scope"/>).</param>
    public IReadOnlyList<AdminConditionEpisode> EpisodesOf(string scope)
    {
        lock (_module.Lock)
        {
            return _scopes.TryGetValue(scope, out Dictionary<string, Episode>? episodes)
                ? [.. episodes.Values.Select(episode => View(episode, RaiseSince(episode)))]
                : [];
        }
    }

    /// <summary>
    /// Applies the policy now: clears the conditions time has ended, forgets the counts time has
    /// passed, and measures the windows again. <see cref="AdminConditionTrackers.Tick"/> calls it every
    /// background cycle; a producer may call it as well, before a fact that its policy should see
    /// time pass first.
    /// </summary>
    /// <returns>
    /// Whether there was anything to do: under <see cref="AdminConditionPolicy.ForgetAfter"/>, whether
    /// the check was due; under every other policy, whether a condition ended.
    /// </returns>
    public bool Tick()
    {
        lock (_module.Lock)
        {
            DateTimeOffset now = _module.Clock.GetUtcNow();

            return _policy.Kind switch
            {
                AdminConditionPolicyKind.ClearAfterQuietPeriod => TickQuiet(now),
                AdminConditionPolicyKind.ForgetAfter => TickForget(now),
                AdminConditionPolicyKind.SlidingWindow => TickWindow(now),
                AdminConditionPolicyKind.RunOfClockPeriods => TickRun(now),
                _ => false,
            };
        }
    }

    /// <summary>
    /// The one elapsed-time comparison every policy makes, with the clock-set-back rule; the module's
    /// window and per-scope cap make it too.
    /// </summary>
    internal static bool Elapsed(DateTimeOffset? since, DateTimeOffset now, TimeSpan period) => WorkSchedule.IsDue(since, now, period);

    private AdminConditionEpisode Report(
        AdminConditionFact fact,
        bool occurred,
        Func<AdminConditionEpisode, AdminConditionEvent?> raising,
        Func<AdminConditionEpisode, AdminConditionEvent> clearing)
    {
        ArgumentNullException.ThrowIfNull(fact);
        ArgumentNullException.ThrowIfNull(raising);
        ArgumentNullException.ThrowIfNull(clearing);

        if (_policy.ReportsSince && fact.Since is null)
        {
            throw new ArgumentException($"The conditions of this tracker are reported with when they began; {fact.Condition} was not.", nameof(fact));
        }

        if (fact.Since is not null && _policy.Kind != AdminConditionPolicyKind.ClearOnAbsence)
        {
            throw new ArgumentException($"Only a condition its producer measures is reported with when it began; {fact.Condition} was.", nameof(fact));
        }

        lock (_module.Lock)
        {
            DateTimeOffset now = _module.Clock.GetUtcNow();
            bool run = _policy.Kind == AdminConditionPolicyKind.RunOfClockPeriods;

            if (run && _episodes.TryGetValue(fact.Condition, out Episode? previous) && RunIsOver(previous, now))
            {
                End(previous, previous.Clearing);
            }

            Episode episode = Find(fact, now, raising, clearing);
            Settle(episode);

            episode.Raising = raising;
            episode.Clearing = clearing;
            episode.ReportedSince = fact.Since;
            episode.LastAt = now;
            episode.Occurrences++;
            episode.UncountedSince ??= now;
            episode.Uncounted++;

            if (occurred)
            {
                Keep(episode, fact, now);
            }

            if (!run || RunHasLasted(episode, now))
            {
                Evaluate(episode, now);
            }

            Settle(episode);

            return View(episode, RaiseSince(episode));
        }
    }

    private Episode Find(
        AdminConditionFact fact,
        DateTimeOffset now,
        Func<AdminConditionEpisode, AdminConditionEvent?> raising,
        Func<AdminConditionEpisode, AdminConditionEvent> clearing)
    {
        if (_episodes.TryGetValue(fact.Condition, out Episode? episode))
        {
            return episode;
        }

        episode = new Episode(fact.Scope, fact.Condition, fact.Since ?? now, raising, clearing);
        _episodes.Add(fact.Condition, episode);

        if (!_scopes.TryGetValue(fact.Scope, out Dictionary<string, Episode>? scope))
        {
            scope = new Dictionary<string, Episode>(_keys);
            _scopes.Add(fact.Scope, scope);
        }

        scope.Add(fact.Condition, episode);

        return episode;
    }

    private void Keep(Episode episode, AdminConditionFact fact, DateTimeOffset now)
    {
        if (fact.SampleId is string sample && episode.Samples.Count < AdminEventEnvelope.MaximumSampleIds)
        {
            episode.Samples.Add(sample);
        }

        if (_policy.Kind == AdminConditionPolicyKind.SlidingWindow)
        {
            episode.Entries.Add(new Entry(now, fact.CountedBy, fact.SampleId, ++_sequence));
        }
    }

    /// <summary>Has the producer judge the condition now, and raises or clears it by its answer.</summary>
    private void Evaluate(Episode episode, DateTimeOffset now)
    {
        bool window = _policy.Kind == AdminConditionPolicyKind.SlidingWindow;

        if (window)
        {
            episode.Entries.RemoveAll(entry => Elapsed(entry.At, now, _policy.Period));
        }

        AdminConditionEpisode view = View(episode, RaiseSince(episode));

        if (episode.Raising(view) is AdminConditionEvent described)
        {
            if (!_raisingIds.Contains(described.Definition.Id))
            {
                throw new ArgumentException($"Admin Event {described.Definition.Id} {described.Definition.Name} does not raise the conditions of this tracker.");
            }

            episode.RaisedSince = view.Since;
            AdminEvent beginning = Create(episode, view.Since, described);
            AdminEventWriteOutcome outcome = _module.FloodControl.Raise(beginning);

            if (outcome == AdminEventWriteOutcome.Written || episode.WrittenRaiseSince is null)
            {
                episode.WrittenRaiseSince = view.Since;
            }

            episode.Raised = true;
            episode.LastRaised = beginning;

            return;
        }

        if (!episode.Raised)
        {
            return;
        }

        if (!window)
        {
            End(episode, episode.Clearing);

            // Stryker disable once Statement: End above forgot the condition and had the flood control clear it, which writes no second clear for a condition it no longer holds; the rest changes only the forgotten condition
            return;
        }

        // The occurrences stay counted towards the next beginning, but the condition they belonged
        // to has ended: one that begins again begins with the first occurrence after this clear.
        WriteClear(episode, episode.Clearing);
        episode.Raised = false;
        episode.RaisedSince = null;
        episode.ClearedThrough = _sequence;
    }

    /// <summary>Forgets the condition, and clears it if it was raised.</summary>
    private void End(Episode episode, Func<AdminConditionEpisode, AdminConditionEvent> clearing)
    {
        Remove(episode);

        if (!episode.Raised)
        // Stryker disable once Block,Statement: a condition not raised was never handed to the flood control, or was cleared there already, and the flood control writes no clear for a condition it does not hold
        {
            return;
        }

        Settle(episode);
        WriteClear(episode, clearing);
        episode.Raised = false;
    }

    private void WriteClear(Episode episode, Func<AdminConditionEpisode, AdminConditionEvent> clearing)
    {
        DateTimeOffset since = _policy.Count switch
        {
            AdminConditionCount.SinceLastWritten => episode.WrittenSince,
            AdminConditionCount.SinceReported => episode.ReportedSince.GetValueOrDefault(),
            AdminConditionCount.SinceReportedOnceWritten => episode.WrittenRaiseSince.GetValueOrDefault(),
            _ => episode.RaisedSince.GetValueOrDefault(episode.FirstAt),
        };
        AdminConditionEvent described = clearing(View(episode, since));

        if (described.Definition.Id != Clearing.Id)
        {
            throw new ArgumentException($"Admin Event {described.Definition.Id} {described.Definition.Name} does not clear the conditions of this tracker; {Clearing.Id} {Clearing.Name} does.", nameof(clearing));
        }

        _module.FloodControl.Clear(Create(episode, since, described));
    }

    private void Remove(Episode episode)
    {
        _episodes.Remove(episode.Condition);
        Dictionary<string, Episode> scope = _scopes[episode.Scope];
        scope.Remove(episode.Condition);

        if (scope.Count == 0)
        // Stryker disable once Block,Statement: an empty scope holds no condition, so every answer is the same with it kept; it only stays in memory
        {
            _scopes.Remove(episode.Scope);
        }
    }

    /// <summary>
    /// Under <see cref="AdminConditionCount.SinceLastWritten"/>, starts a new count once the event
    /// last raised has been written, by its raise or by the flood control's repeat of it: every
    /// occurrence counted so far is in that event.
    /// </summary>
    private void Settle(Episode episode)
    {
        if (_policy.Count != AdminConditionCount.SinceLastWritten
            || episode.LastRaised is not AdminEvent raised
            || !_module.FloodControl.WasWritten(raised))
        {
            return;
        }

        episode.WrittenSince = episode.UncountedSince.GetValueOrDefault(episode.WrittenSince);
        episode.UncountedSince = null;
        episode.Uncounted = 0;
        episode.LastRaised = null;
    }

    private DateTimeOffset RaiseSince(Episode episode) => _policy.Kind switch
    {
        AdminConditionPolicyKind.SlidingWindow => episode.RaisedSince
            ?? episode.Entries.FirstOrDefault(entry => entry.Sequence > episode.ClearedThrough)?.At
            ?? episode.FirstAt,
        _ when _policy.Count == AdminConditionCount.SinceLastWritten => episode.UncountedSince.GetValueOrDefault(episode.WrittenSince),
        _ when _policy.ReportsSince => episode.ReportedSince.GetValueOrDefault(),
        _ => episode.FirstAt,
    };

    private AdminConditionEpisode View(Episode episode, DateTimeOffset since)
    {
        if (_policy.Kind == AdminConditionPolicyKind.SlidingWindow)
        {
            List<Entry> distinct = [.. episode.Entries.DistinctBy(entry => entry.CountedBy, StringComparer.Ordinal)];

            return new AdminConditionEpisode(
                episode.Condition,
                episode.Scope,
                since,
                episode.Entries.Count,
                distinct.Count,
                [.. distinct.Select(entry => entry.SampleId).OfType<string>()],
                episode.Raised);
        }

        // Stryker disable once Conditional: only the count since the last written event is ever settled, so under every other count the occurrences not yet counted are all of them
        return new AdminConditionEpisode(
            episode.Condition,
            episode.Scope,
            since,
            _policy.Count == AdminConditionCount.SinceLastWritten ? episode.Uncounted : episode.Occurrences,
            0,
            [.. episode.Samples],
            episode.Raised);
    }

    private static AdminEvent Create(Episode episode, DateTimeOffset since, AdminConditionEvent described) =>
        described.Definition.Create(
            new AdminEventEnvelope(episode.Condition, since, described.CorrelationId, [.. described.SampleIds.Take(AdminEventEnvelope.MaximumSampleIds)]),
            [.. described.Values]);

    private bool TickQuiet(DateTimeOffset now)
    {
        bool ended = false;

        foreach (Episode episode in Ordered())
        {
            if (Elapsed(episode.LastAt, now, _policy.Period))
            {
                End(episode, episode.Clearing);
                ended = true;
            }
            else if (_policy.Count == AdminConditionCount.SinceBeginning)
            {
                Evaluate(episode, now);
            }
        }

        return ended;
    }

    private bool TickForget(DateTimeOffset now)
    {
        if (!Elapsed(_lastForgetPass, now, _policy.Interval))
        {
            return false;
        }

        _lastForgetPass = now;

        foreach ((string scope, Dictionary<string, Episode> episodes) in _scopes.ToList())
        {
            bool forgot = false;

            foreach (Episode episode in episodes.Values.ToList())
            {
                if (Elapsed(episode.LastAt, now, _policy.Period))
                {
                    End(episode, episode.Clearing);
                    forgot = true;
                }
            }

            if (forgot)
            {
                ScopeForgotten?.Invoke(scope);
            }
        }

        return true;
    }

    private bool TickWindow(DateTimeOffset now)
    {
        bool ended = false;

        foreach (Episode episode in Ordered())
        {
            bool raised = episode.Raised;
            Evaluate(episode, now);
            ended |= raised && !episode.Raised;

            if (episode.Entries.Count == 0 && !episode.Raised)
            {
                // Nothing left to count and nothing raised: the condition is forgotten.
                Remove(episode);
            }
        }

        return ended;
    }

    private bool TickRun(DateTimeOffset now)
    {
        bool ended = false;

        foreach (Episode episode in Ordered())
        {
            if (RunIsOver(episode, now))
            {
                End(episode, episode.Clearing);
                ended = true;
            }
        }

        return ended;
    }

    /// <summary>Every condition, scope by scope in the order the scopes began, each in the order its conditions began.</summary>
    private List<Episode> Ordered() => [.. _scopes.Values.SelectMany(episodes => episodes.Values)];

    /// <summary>Whether a whole clock period lies between the run's last occurrence and now, or the clock has been set back behind it.</summary>
    private bool RunIsOver(Episode episode, DateTimeOffset now) =>
        Elapsed(PeriodOf(episode.LastAt), PeriodOf(now), _policy.Period * 2);

    /// <summary>Whether the run has had an occurrence in each of its clock periods in a row.</summary>
    private bool RunHasLasted(Episode episode, DateTimeOffset now) =>
        PeriodOf(now) - PeriodOf(episode.FirstAt) >= _policy.Period * (_policy.PeriodsInARow - 1);

    /// <summary>The start of the clock period an instant falls in, counted from midnight UTC.</summary>
    private DateTimeOffset PeriodOf(DateTimeOffset at) => new(at.UtcTicks - (at.UtcTicks % _policy.Period.Ticks), TimeSpan.Zero);

    /// <summary>One occurrence under <see cref="AdminConditionPolicy.SlidingWindow"/>; <paramref name="Sequence"/> numbers them in the order they were counted.</summary>
    private sealed record Entry(DateTimeOffset At, string? CountedBy, string? SampleId, long Sequence);

    /// <summary>What the tracker knows of one condition, from its first fact to its end.</summary>
    private sealed class Episode(
        string scope,
        string condition,
        DateTimeOffset firstAt,
        Func<AdminConditionEpisode, AdminConditionEvent?> raising,
        Func<AdminConditionEpisode, AdminConditionEvent> clearing)
    {
        public string Scope { get; } = scope;

        /// <summary>The key, in the spelling it was first reported in.</summary>
        public string Condition { get; } = condition;

        public DateTimeOffset FirstAt { get; } = firstAt;

        public DateTimeOffset LastAt { get; set; } = firstAt;

        public int Occurrences { get; set; }

        public bool Raised { get; set; }

        /// <summary>The <c>Since</c> its events carry while raised; under the window, null once cleared.</summary>
        public DateTimeOffset? RaisedSince { get; set; }

        /// <summary>The latest raising description, which a tick judges the condition by.</summary>
        public Func<AdminConditionEpisode, AdminConditionEvent?> Raising { get; set; } = raising;

        /// <summary>The latest clearing description, which time ends the condition with.</summary>
        public Func<AdminConditionEpisode, AdminConditionEvent> Clearing { get; set; } = clearing;

        public List<string> Samples { get; } = [];

        /// <summary>The first occurrence no written event counted, or null when there is none.</summary>
        public DateTimeOffset? UncountedSince { get; set; }

        /// <summary>The occurrences no written event counted.</summary>
        public int Uncounted { get; set; }

        /// <summary>The <c>Since</c> of the last event written, which the clear carries under <see cref="AdminConditionCount.SinceLastWritten"/>.</summary>
        public DateTimeOffset WrittenSince { get; set; } = firstAt;

        /// <summary>When the producer last reported the condition began, under <see cref="AdminConditionPolicy.ClearOnAbsenceSince"/>.</summary>
        public DateTimeOffset? ReportedSince { get; set; }

        /// <summary>
        /// The <c>Since</c> the last raise the flood control wrote carried, or the first raise's while none
        /// was written: what the clear carries under <see cref="AdminConditionCount.SinceReportedOnceWritten"/>.
        /// </summary>
        public DateTimeOffset? WrittenRaiseSince { get; set; }

        /// <summary>The event last raised, until it is known to be written.</summary>
        public AdminEvent? LastRaised { get; set; }

        public List<Entry> Entries { get; } = [];

        /// <summary>The number of the last occurrence counted when the condition last cleared, or zero before any clear.</summary>
        public long ClearedThrough { get; set; }
    }
}
