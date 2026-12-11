namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>The outcome of one pass over every registered <see cref="IBackgroundWorkUnit"/>.</summary>
/// <param name="Outcomes">One outcome per registered unit, in the order the units ran.</param>
public sealed record BackgroundCycleReport(IReadOnlyList<BackgroundWorkUnitOutcome> Outcomes)
{
    /// <summary>Whether every unit ran without throwing.</summary>
    public bool Succeeded => Outcomes.All(outcome => outcome.Succeeded);
}
