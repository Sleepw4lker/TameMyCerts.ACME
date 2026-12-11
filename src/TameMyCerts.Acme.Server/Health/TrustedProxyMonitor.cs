using System.Net;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// The two signs that the Trusted Proxies and the reverse proxy in front disagree, held for the
/// Readiness Report: a Trusted Proxy's request without a readable <c>X-Forwarded-For</c>, and,
/// while the list names any proxy, a request carrying one from an address that is not on it.
/// </summary>
/// <remarks>
/// <para>
/// Each is a readiness warning and nothing more: no Admin Event and no Diagnostic Log line, because
/// the second is something any sender can cause, and an anonymous sender must not be able to drive
/// the Event Log or fill the log. What is held is one sighting per warning, the last, so memory does
/// not grow with the senders.
/// </para>
/// <para>
/// A warning stands for <see cref="QuietPeriod"/> after its last sighting and then clears by itself:
/// once the proxy sends the header, or the list names it, nothing renews it. The age is measured on
/// the monotonic clock, so that a clock set back neither keeps nor drops one.
/// </para>
/// <para>
/// A Trusted Proxy's request to the health endpoints without the header is not a sighting: a load
/// balancer's own health probe carries no forwarding header, and is judged by its connection
/// address as before. A header whose last hop cannot be read is a sighting wherever it was sent.
/// The second warning is advisory: a client that writes the header itself raises it too, so it is
/// not raised at all while the list is empty, and alone it is nothing to alert on.
/// </para>
/// </remarks>
public sealed class TrustedProxyMonitor(TimeProvider clock)
{
    /// <summary>The stable name of the warning about a Trusted Proxy's request without the header.</summary>
    public const string TrustedProxyWithoutForwardedFor = "TrustedProxyWithoutForwardedFor";

    /// <summary>The stable name of the warning about the header from an address not on the list.</summary>
    public const string ForwardedForFromUnlistedAddress = "ForwardedForFromUnlistedAddress";

    /// <summary>How long a warning stands after the last request that raised it.</summary>
    public static readonly TimeSpan QuietPeriod = TimeSpan.FromHours(1);

    private readonly Lock _gate = new();
    private Sighting? _withoutHeader;
    private Sighting? _fromUnlisted;

    /// <summary>Notes that a Trusted Proxy sent a request without <c>X-Forwarded-For</c>, or with a last hop that cannot be read.</summary>
    /// <param name="proxy">The proxy's address.</param>
    public void NoteTrustedProxyWithoutHeader(IPAddress proxy)
    {
        Sighting sighting = SightingOf(proxy);

        lock (_gate)
        {
            _withoutHeader = sighting;
        }
    }

    /// <summary>Notes that a request carrying <c>X-Forwarded-For</c> came from an address not on the list.</summary>
    /// <param name="sender">The connection's address, or none.</param>
    public void NoteHeaderFromUnlistedAddress(IPAddress? sender)
    {
        Sighting sighting = SightingOf(sender);

        lock (_gate)
        {
            _fromUnlisted = sighting;
        }
    }

    /// <summary>The warnings that stand now, in a fixed order; empty when none does.</summary>
    public IReadOnlyList<CertificationAuthorityWarningDocument> Warnings
    {
        get
        {
            Sighting? withoutHeader;
            Sighting? fromUnlisted;

            lock (_gate)
            {
                withoutHeader = _withoutHeader;
                fromUnlisted = _fromUnlisted;
            }

            List<CertificationAuthorityWarningDocument> warnings = [];

            if (Standing(withoutHeader) is Sighting proxy)
            {
                warnings.Add(new CertificationAuthorityWarningDocument
                {
                    Warning = TrustedProxyWithoutForwardedFor,
                    Detail =
                        $"A request from the Trusted Proxy {proxy.Address} arrived without a readable X-Forwarded-For, last at {AcmeTimestamp.Format(proxy.At.UtcDateTime)}, " +
                        "and was attributed to the proxy itself: rate limits count it against the proxy, and Audit Events name the proxy. " +
                        "Have the proxy set X-Forwarded-For to the client's address, written in full, on every request it forwards. " +
                        $"This clears {QuietPeriod.TotalMinutes:0} minutes after the last such request.",
                });
            }

            if (Standing(fromUnlisted) is Sighting sender)
            {
                warnings.Add(new CertificationAuthorityWarningDocument
                {
                    Warning = ForwardedForFromUnlistedAddress,
                    Detail =
                        $"A request from {sender.Address}, which {TrustedProxyOptions.Setting} does not list, carried X-Forwarded-For, " +
                        $"last at {AcmeTimestamp.Format(sender.At.UtcDateTime)}. The header was ignored and the request attributed to {sender.Address}. " +
                        $"If that is a reverse proxy in front of this ACME Server, add its address to {TrustedProxyOptions.Setting}; " +
                        "otherwise the sender wrote the header itself. " +
                        $"This clears {QuietPeriod.TotalMinutes:0} minutes after the last such request.",
                });
            }

            return warnings;
        }
    }

    private Sighting SightingOf(IPAddress? address)
    {
        string text = ClientAddress.Text(address);

        return new Sighting(text.Length is 0 ? "an unknown address" : text, clock.GetUtcNow(), clock.GetTimestamp());
    }

    private Sighting? Standing(Sighting? sighting) =>
        sighting is not null && clock.GetElapsedTime(sighting.Timestamp) < QuietPeriod ? sighting : null;

    private sealed record Sighting(string Address, DateTimeOffset At, long Timestamp);
}
