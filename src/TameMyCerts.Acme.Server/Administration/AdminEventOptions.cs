namespace TameMyCerts.Acme.Server.Administration;

/// <summary>
/// The one threshold of the Admin channel that is the deployment's to choose: how many terminal
/// failures in a row of the same Account and Identifier, or Certificate Template, are a client that
/// keeps failing (Admin Events 6600, 6601 and 6602; ADR 0125).
/// </summary>
/// <remarks>
/// Every other value of the Admin channel is a constant recorded in ADR 0009: the flood control's
/// cap and repeat, how many conditions of one Account are written singly, and how long a pair is
/// remembered. This one is a setting because the right answer depends on who reads the channel: a
/// small deployment wants to hear of the first failure, and one whose monitoring alerts on every
/// Warning may want a client to fail a few runs first.
/// </remarks>
public sealed class AdminEventOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Acme:AdminEvents";

    /// <summary>The fewest failures in a row accepted: the first failure.</summary>
    public const int MinimumClientFailuresInARow = 1;

    /// <summary>The failures in a row that are a condition unless the deployment sets another: the first.</summary>
    public const int DefaultClientFailuresInARow = 1;

    /// <summary>The most failures in a row accepted: ten client runs, ten days for a daily job.</summary>
    public const int MaximumClientFailuresInARow = 10;

    /// <summary>
    /// How many terminal failures in a row of the same Account and Identifier, or Certificate
    /// Template, are a condition. The first, by default: a client retries only at its next run.
    /// </summary>
    public int ClientFailuresInARow { get; set; } = DefaultClientFailuresInARow;
}
