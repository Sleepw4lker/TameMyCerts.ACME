namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// The per-scope cap on one-off Admin Events: at most a number of occurrences per scope in a window,
/// written through <see cref="AdminEventFloodControl.Occur"/>, and one summary per scope counting the
/// rest once its window has ended (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// An occurrence is not a condition: nothing clears it, and no tracker pairs it, so the cap is the
/// module's one rule for events written through <see cref="AdminEventFloodControl.Occur"/>. It comes
/// before the flood control's hourly cap on the whole channel, so that one scope, such as one
/// Certification Authority, cannot use up the hour for every other condition.
/// </para>
/// <para>
/// A scope's window begins with its first occurrence and ends once its span has passed, by the
/// wall-clock comparison every tracker makes, with the clock-set-back rule of
/// <see cref="BackgroundWork.WorkSchedule.IsDue"/>. Its owner dates each call from its own reading of
/// the clock, because the same reading dates the event it writes. Every call ends the windows that
/// are over first, in the order the scopes began; <see cref="Tick"/> is that call when no occurrence
/// comes.
/// </para>
/// </remarks>
public sealed class AdminOccurrenceCap
{
    private readonly AdminEventFloodControl _floodControl;
    private readonly int _perWindow;
    private readonly TimeSpan _window;
    private readonly Func<AdminOccurrencesHeldBack, AdminEvent> _summary;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Window> _windows;

    /// <summary>Creates the cap in front of the flood control.</summary>
    /// <param name="floodControl">Writes every occurrence and summary.</param>
    /// <param name="perWindow">How many occurrences of one scope are written in one window.</param>
    /// <param name="window">The span a scope's occurrences are counted over.</param>
    /// <param name="scopes">How scopes compare; a summary carries the spelling of the window's first occurrence.</param>
    /// <param name="summary">Describes the summary of what one scope's window held back.</param>
    public AdminOccurrenceCap(
        AdminEventFloodControl floodControl,
        int perWindow,
        TimeSpan window,
        StringComparer scopes,
        Func<AdminOccurrencesHeldBack, AdminEvent> summary)
    {
        ArgumentNullException.ThrowIfNull(floodControl);
        ArgumentOutOfRangeException.ThrowIfLessThan(perWindow, 1);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(window, TimeSpan.Zero);
        ArgumentNullException.ThrowIfNull(scopes);
        ArgumentNullException.ThrowIfNull(summary);

        _floodControl = floodControl;
        _perWindow = perWindow;
        _window = window;
        _summary = summary;
        _windows = new Dictionary<string, Window>(scopes);
    }

    /// <summary>
    /// Reports an occurrence of a scope: ends the windows that are over, then writes the occurrence
    /// unless its scope's window has written its number already, in which case it is held back for the
    /// summary.
    /// </summary>
    /// <param name="scope">What the occurrence is capped by, such as its Certification Authority.</param>
    /// <param name="now">When it occurred.</param>
    /// <param name="occurrence">Describes the occurrence's event; called only when it is written.</param>
    /// <returns>Whether the occurrence was written rather than held back.</returns>
    public bool Occur(string scope, DateTimeOffset now, Func<AdminEvent> occurrence)
    {
        ArgumentNullException.ThrowIfNull(occurrence);

        lock (_lock)
        {
            EndWindows(now);

            if (!_windows.TryGetValue(scope, out Window? window))
            {
                window = new Window(now);
                _windows[scope] = window;
            }

            if (window.Written >= _perWindow)
            {
                window.HeldBack++;

                return false;
            }

            window.Written++;
            _floodControl.Occur(occurrence());

            return true;
        }
    }

    /// <summary>
    /// Ends every scope's window that is over by <paramref name="now"/>, writing its summary if anything
    /// was held back. <see cref="Occur"/> does the same first; this is for when no occurrence comes.
    /// </summary>
    /// <param name="now">The time to end the windows by.</param>
    public void Tick(DateTimeOffset now)
    {
        lock (_lock)
        {
            EndWindows(now);
        }
    }

    private void EndWindows(DateTimeOffset now)
    {
        string[] known = [.. _windows.Keys];

        foreach (string scope in known)
        {
            Window window = _windows[scope];

            if (!AdminConditionTracker.Elapsed(window.Start, now, _window))
            {
                continue;
            }

            _windows.Remove(scope);

            if (window.HeldBack is 0)
            {
                continue;
            }

            _floodControl.Occur(_summary(new AdminOccurrencesHeldBack(scope, window.Start, window.Start + _window, window.HeldBack)));
        }
    }

    /// <summary>One scope's window: how many occurrences were written in it and how many held back.</summary>
    private sealed class Window(DateTimeOffset start)
    {
        public DateTimeOffset Start { get; } = start;

        public int Written { get; set; }

        public int HeldBack { get; set; }
    }
}
