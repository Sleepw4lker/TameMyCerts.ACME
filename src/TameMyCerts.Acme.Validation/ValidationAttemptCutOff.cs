namespace TameMyCerts.Acme.Validation;

/// <summary>Which limit, if any, cut a Validation attempt off (<see cref="ValidationAttemptBudget.Classify"/>).</summary>
public enum ValidationAttemptCutOff
{
    /// <summary>No limit: the attempt failed by itself, and the exception says how.</summary>
    None,

    /// <summary>The attempt's own time ran out, or the transport's limit that stands for it.</summary>
    Attempt,

    /// <summary>A step's own limit ran out before the attempt's (<see cref="ValidationAttemptBudget.Step"/>).</summary>
    Step,

    /// <summary>
    /// Whoever started the attempt cancelled it, which ends no attempt with a Failure Class: the
    /// cancellation is passed on.
    /// </summary>
    Caller,
}
