namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>What one <see cref="IBackgroundWorkUnit"/> did during a cycle.</summary>
/// <param name="Name">The unit's <see cref="IBackgroundWorkUnit.Name"/>.</param>
/// <param name="Ran">Whether the unit attempted its work: false only for a unit that was not due this cycle.</param>
/// <param name="Failure">The message of what the unit threw; null when it ran to completion or was not due.</param>
public sealed record BackgroundWorkUnitOutcome(string Name, bool Ran, string? Failure)
{
    /// <summary>Whether the unit ran without throwing.</summary>
    public bool Succeeded => Failure is null;
}
