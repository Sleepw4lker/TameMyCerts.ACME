using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// What every Admin Event carries before anything specific to it: which condition it is about,
/// since when, and how to find the detail (ADR 0009). The Diagnostic Log ships at Warning, so an
/// Admin Event has to stand on its own: the envelope carries the values its message names.
/// </summary>
/// <param name="Condition">
/// The condition's key: what the condition is and what it is about, such as
/// <c>CertificationAuthorityUnreachable/CONTOSO-CA</c>. The flood control keeps its state by it,
/// so the event that begins a condition, any that escalates it and the one that clears it carry the
/// same key.
/// </param>
/// <param name="Since">When the condition began.</param>
/// <param name="CorrelationId">
/// The correlation identifier of a single occurrence, which finds its Diagnostic Log lines, or of
/// the background run that measured an aggregate; <see cref="CorrelationContext.None"/> when none applies.
/// </param>
/// <param name="SampleIds">
/// For an aggregate, up to <see cref="MaximumSampleIds"/> identifiers of the Accounts, Orders or
/// Authorizations it was counted from; empty for a single occurrence.
/// </param>
public sealed record AdminEventEnvelope(
    string Condition,
    DateTimeOffset Since,
    string CorrelationId,
    IReadOnlyList<string> SampleIds)
{
    /// <summary>The most sample identifiers an aggregate carries: enough to start from, few enough to read.</summary>
    public const int MaximumSampleIds = 3;

    /// <summary>An envelope for a condition that one occurrence raised, found by its correlation identifier.</summary>
    public static AdminEventEnvelope ForOccurrence(string condition, DateTimeOffset since, string correlationId) =>
        new(condition, since, correlationId, []);

    /// <summary>
    /// An envelope for a condition counted from many occurrences, carrying the first
    /// <see cref="MaximumSampleIds"/> of the identifiers it was counted from.
    /// </summary>
    public static AdminEventEnvelope ForAggregate(string condition, DateTimeOffset since, string correlationId, IEnumerable<string> sampleIds) =>
        new(condition, since, correlationId, [.. sampleIds.Take(MaximumSampleIds)]);
}
