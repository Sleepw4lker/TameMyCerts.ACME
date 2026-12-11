namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The words the Readiness Report's <c>validation.state</c> takes. Monitoring matches on them, so
/// they are as permanent as an Admin Event's name: a word is never renamed, only added.
/// </summary>
public static class ValidationEngineStates
{
    /// <summary>No measurement has been taken since the ACME Server started.</summary>
    public const string NotMeasured = "notMeasured";

    /// <summary>No Challenge has been due for longer than the threshold, and the queue can be read.</summary>
    public const string Running = "running";

    /// <summary>Challenges have been due for longer than the threshold: the engine is not attempting them.</summary>
    public const string Stalled = "stalled";

    /// <summary>The queue has not been readable for longer than the threshold.</summary>
    public const string QueueUnreadable = "queueUnreadable";
}
