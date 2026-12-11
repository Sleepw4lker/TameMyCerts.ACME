namespace TameMyCerts.Acme.Domain;

/// <summary>What a problem document may echo back from the request that caused it.</summary>
public static class ProblemDetail
{
    /// <summary>
    /// How much of a value from the request is echoed. Values this long are already a mistake;
    /// echoing an unbounded one only turns the endpoint into an amplifier.
    /// </summary>
    private const int MaximumEchoedLength = 64;

    /// <summary>
    /// The value as a problem document may quote it: unchanged when short, otherwise cut short,
    /// never through a surrogate pair, and marked as cut. Characters are not escaped here: the
    /// problem document is JSON, and the Diagnostic Log and the Audit Events neutralise what they
    /// write (<see cref="UntrustedText.Neutralise"/>).
    /// </summary>
    public static string Echo(string value) =>
        value.Length <= MaximumEchoedLength ? value : UntrustedText.Cut(value, MaximumEchoedLength) + "...";
}
