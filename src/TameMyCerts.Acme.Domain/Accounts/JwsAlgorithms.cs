namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// The JOSE name of each <see cref="JwsAlgorithm"/>: the <c>alg</c> header value a client signs
/// with, and the list a <c>badSignatureAlgorithm</c> problem offers it (RFC 8555 §6.2).
/// </summary>
/// <remarks>
/// The one place a name is written, so that what is parsed and what is advertised cannot drift
/// apart. The names are not the enum members' identifiers: a JOSE name such as <c>ML-DSA-65</c> is
/// not a valid C# identifier, so a new algorithm adds a member and a row here. Which algorithms
/// are accepted is decided by the release, never by a setting (ADR 0113).
/// </remarks>
public static class JwsAlgorithms
{
    /// <summary>Every accepted algorithm with its name, in the order they are advertised.</summary>
    private static readonly (JwsAlgorithm Algorithm, string Name)[] s_table =
    [
        (JwsAlgorithm.RS256, "RS256"),
        (JwsAlgorithm.ES256, "ES256"),
        (JwsAlgorithm.ES384, "ES384"),
        (JwsAlgorithm.ES512, "ES512"),
    ];

    private static readonly Dictionary<string, JwsAlgorithm> s_byName =
        s_table.ToDictionary(entry => entry.Name, entry => entry.Algorithm, StringComparer.Ordinal);

    private static readonly Dictionary<JwsAlgorithm, string> s_byAlgorithm =
        s_table.ToDictionary(entry => entry.Algorithm, entry => entry.Name);

    /// <summary>The names of the accepted algorithms, in the order a <c>badSignatureAlgorithm</c> problem lists them.</summary>
    public static IReadOnlyList<string> Names { get; } = [.. s_table.Select(entry => entry.Name)];

    /// <summary>The algorithm an <c>alg</c> header names, compared exactly as RFC 7515 §4.1.1 has it (case-sensitive).</summary>
    /// <returns>Whether the name is one of the accepted algorithms.</returns>
    public static bool TryParse(string name, out JwsAlgorithm algorithm) => s_byName.TryGetValue(name, out algorithm);

    /// <summary>The <c>alg</c> header value of an algorithm.</summary>
    public static string NameOf(JwsAlgorithm algorithm) => s_byAlgorithm[algorithm];
}
