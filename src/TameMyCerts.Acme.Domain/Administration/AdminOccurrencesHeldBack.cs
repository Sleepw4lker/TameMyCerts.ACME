namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// What an <see cref="AdminOccurrenceCap"/> held back of one scope in one window, which the scope's
/// summary event counts once the window has ended.
/// </summary>
/// <param name="Scope">The scope, in the spelling its first occurrence of the window was reported in.</param>
/// <param name="Start">When the window began: the scope's first occurrence in it.</param>
/// <param name="End">When the window ended: <paramref name="Start"/> and the window's span.</param>
/// <param name="Count">How many occurrences were held back.</param>
public sealed record AdminOccurrencesHeldBack(string Scope, DateTimeOffset Start, DateTimeOffset End, int Count);
