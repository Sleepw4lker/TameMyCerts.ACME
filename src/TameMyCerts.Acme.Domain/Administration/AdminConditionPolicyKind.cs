namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>The policies of <see cref="AdminConditionPolicy"/>.</summary>
internal enum AdminConditionPolicyKind
{
    ClearOnAbsence,
    ClearAfterQuietPeriod,
    ForgetAfter,
    SlidingWindow,
    RunOfClockPeriods,
}
