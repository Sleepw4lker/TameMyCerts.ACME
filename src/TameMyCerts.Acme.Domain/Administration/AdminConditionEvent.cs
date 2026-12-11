namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// What a producer says an event of its condition carries; the <see cref="AdminConditionTracker"/>
/// adds the envelope's condition key and <c>Since</c>, which are its own to keep.
/// </summary>
/// <param name="Definition">The event: one of the tracker's raising events, or its clearing event.</param>
/// <param name="CorrelationId">The correlation identifier the envelope carries.</param>
/// <param name="SampleIds">The samples the envelope carries, of which it keeps the first <see cref="AdminEventEnvelope.MaximumSampleIds"/>.</param>
/// <param name="Values">The event's own fields, in order.</param>
public sealed record AdminConditionEvent(
    AdminEventDefinition Definition,
    string CorrelationId,
    IReadOnlyList<string> SampleIds,
    IReadOnlyList<string> Values);
