using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// The order in which the Certification Authorities publishing a Certificate Template are tried
/// for one submission (ADR 0061).
/// </summary>
/// <remarks>
/// <para>
/// Random among those not known to be unreachable, so that every node of a farm spreads its
/// submissions the same way without sharing state (ADR 0005), and so that one Certification
/// Authority's outage costs nothing but the probe interval. Those the last probe or submission
/// could not reach come last rather than not at all: a probe is at most an interval old, and an
/// Order is not refused on a stale one. The submission tries them in this order and stops at the
/// first that answers.
/// </para>
/// <para>
/// Nothing makes a renewal prefer the Certification Authority that issued the Predecessor
/// Certificate: nothing in AD CS makes a renewal belong to its old issuer, and a sticky rule would
/// turn one Certification Authority's outage into renewal failures.
/// </para>
/// </remarks>
public sealed class CertificationAuthorityChoice(CertificationAuthorityReachabilityMonitor reachability)
{
    /// <summary>The Certification Authorities to try, in order: the reachable ones shuffled, then the rest shuffled.</summary>
    public IReadOnlyList<string> Order(IReadOnlyList<string> publishers)
    {
        List<string> eligible = [];
        List<string> fallback = [];

        foreach (string name in publishers)
        {
            (reachability.IsKnownUnreachable(name) ? fallback : eligible).Add(name);
        }

        Shuffle(eligible);
        Shuffle(fallback);

        return [.. eligible, .. fallback];
    }

    [SuppressMessage("Security", "CA5394:Do not use insecure randomness", Justification =
        "The shuffle only spreads submissions over the Certification Authorities publishing a template (ADR 0061); " +
        "every one of them is an acceptable choice, so nothing depends on the order being unpredictable.")]
    private static void Shuffle(List<string> names) => Random.Shared.Shuffle(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(names));
}
