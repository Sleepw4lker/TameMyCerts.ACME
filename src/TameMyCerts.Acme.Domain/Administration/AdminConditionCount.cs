namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// What the events of a condition count, and from when (<see cref="AdminConditionPolicy.ClearAfterQuietPeriod"/>),
/// or whose <c>Since</c> a measured condition's events carry (<see cref="AdminConditionPolicy.ClearOnAbsenceSince"/>).
/// </summary>
public enum AdminConditionCount
{
    /// <summary>Every occurrence since the condition began; its events carry the beginning as their <c>Since</c>.</summary>
    SinceBeginning,

    /// <summary>
    /// The occurrences no written event counted; a raise carries the first of them as its <c>Since</c>,
    /// and the clear carries the <c>Since</c> of the last event written.
    /// </summary>
    SinceLastWritten,

    /// <summary>
    /// The producer measures when the condition began and reports it with every finding
    /// (<see cref="AdminConditionFact.Since"/>): a raise carries the one its finding reports, and the
    /// clear the one the last finding reported.
    /// </summary>
    SinceReported,

    /// <summary>
    /// The producer measures when the condition began and reports it with every finding
    /// (<see cref="AdminConditionFact.Since"/>): a raise carries the one its finding reports, and the
    /// clear the one the last raise the flood control wrote carried, or the first raise's while none
    /// was written, so that the clear never carries a <c>Since</c> no written event did.
    /// </summary>
    SinceReportedOnceWritten,
}
