using System.Globalization;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The one rule for every <c>Retry-After</c> the ACME Server sends, and for the seconds a problem
/// document or the audit channel quotes beside it: whole seconds, rounded up so that a client never
/// looks again before the wait is over, and at least one, because <c>0</c> tells it to retry at once.
/// </summary>
public static class RetryAfterHeader
{
    /// <summary>
    /// The whole seconds a <c>Retry-After</c> for this wait carries: rounded up, at least one, and at
    /// most <see cref="int.MaxValue"/>, which a wait that never ends (a duplicate certificate window
    /// reaching past the calendar) saturates at rather than overflowing.
    /// </summary>
    /// <param name="wait">How long the client is to wait.</param>
    public static int Seconds(TimeSpan wait) =>
        (int)Math.Clamp(Math.Ceiling(wait.TotalSeconds), 1, int.MaxValue);

    /// <summary>
    /// The same, but no more than the whole seconds of <paramref name="maximum"/>, for a wait whose
    /// <c>Retry-After</c> is capped (ADR 0038); still at least one.
    /// </summary>
    /// <param name="wait">How long the client is to wait.</param>
    /// <param name="maximum">The longest <c>Retry-After</c> to send.</param>
    public static int Seconds(TimeSpan wait, TimeSpan maximum) =>
        Math.Min(Seconds(wait), (int)Math.Clamp(Math.Floor(maximum.TotalSeconds), 1, int.MaxValue));

    /// <summary>Sets <c>Retry-After</c> for this wait.</summary>
    /// <param name="response">The response that carries it.</param>
    /// <param name="wait">How long the client is to wait.</param>
    /// <returns>The seconds written, for a problem document or a log line to quote.</returns>
    public static int Set(HttpResponse response, TimeSpan wait) => Write(response, Seconds(wait));

    /// <summary>Sets <c>Retry-After</c> for this wait, capped at <paramref name="maximum"/>.</summary>
    /// <param name="response">The response that carries it.</param>
    /// <param name="wait">How long the client is to wait.</param>
    /// <param name="maximum">The longest <c>Retry-After</c> to send.</param>
    /// <returns>The seconds written.</returns>
    public static int Set(HttpResponse response, TimeSpan wait, TimeSpan maximum) => Write(response, Seconds(wait, maximum));

    private static int Write(HttpResponse response, int seconds)
    {
        response.Headers.RetryAfter = seconds.ToString(CultureInfo.InvariantCulture);

        return seconds;
    }
}
