namespace TameMyCerts.Acme.Validation;

/// <summary>How a Validation attempt ended, as its <see cref="ValidationAttemptBudget"/> classes the exception it ended with.</summary>
/// <param name="CutOff">Which limit cut the attempt off, if any.</param>
/// <param name="Step">The step whose own limit ran out, when <paramref name="CutOff"/> is <see cref="ValidationAttemptCutOff.Step"/>.</param>
/// <param name="Class">The attempt's Failure Class.</param>
/// <param name="Detail">
/// What happened in fixed words, as a clause with no final full stop, for a Challenge's error: never
/// the exception's own message, which is localized and may name more than the client's own target
/// (ADR 0086).
/// </param>
public sealed record ValidationAttemptEnd(ValidationAttemptCutOff CutOff, ValidationStep? Step, ValidationAttemptClass Class, string Detail);
