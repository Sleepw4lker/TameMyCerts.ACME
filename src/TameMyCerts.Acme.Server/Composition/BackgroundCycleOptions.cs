namespace TameMyCerts.Acme.Server.Composition;

/// <summary>How often the hosted service invokes the background cycle.</summary>
public sealed class BackgroundCycleOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Acme:BackgroundCycle";

    /// <summary>The time between the start of one cycle and the next. Thirty seconds.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromSeconds(30);
}
