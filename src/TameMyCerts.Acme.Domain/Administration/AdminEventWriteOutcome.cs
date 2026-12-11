namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>What <see cref="AdminEventFloodControl"/> did with an Admin Event it was handed.</summary>
public enum AdminEventWriteOutcome
{
    /// <summary>The event was written to the sink.</summary>
    Written,

    /// <summary>
    /// The event was not due: the condition was already written and has not changed, is not yet due
    /// for its repeat, or was never written and so needs no clear.
    /// </summary>
    NotDue,

    /// <summary>The hourly cap was reached: the event was counted for the window's summary instead.</summary>
    Suppressed,

    /// <summary>The sink refused the event. The failure was logged and counted; nothing was thrown.</summary>
    Failed,
}
