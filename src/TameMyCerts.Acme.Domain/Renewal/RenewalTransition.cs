namespace TameMyCerts.Acme.Domain.Renewal;

/// <summary>
/// What the daily evaluation decided about one certificate: the <see cref="RenewalNotice"/> it
/// moves to, and what the Admin Event about the move says.
/// </summary>
/// <param name="Candidate">The certificate.</param>
/// <param name="To">Where its notice moves.</param>
/// <param name="DueAtUtc">When its renewal was due: when the condition began.</param>
/// <param name="Unrenewed">Its Identifiers that no later certificate covers; empty when it was renewed or revoked.</param>
/// <param name="Successors">The serial numbers of the later certificates that cover its other Identifiers, or all of them.</param>
public sealed record RenewalTransition(
    RenewalCandidate Candidate,
    RenewalNotice To,
    DateTime DueAtUtc,
    IReadOnlyList<string> Unrenewed,
    IReadOnlyList<string> Successors)
{
    /// <summary>
    /// Whether the move is written at all: a certificate settled before anything was written about
    /// it is settled silently, as nobody needs the end of something they never saw begin.
    /// </summary>
    public bool IsSilent => To is RenewalNotice.Resolved && Candidate.Notice is RenewalNotice.None;
}
