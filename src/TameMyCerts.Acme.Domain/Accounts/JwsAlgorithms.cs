using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// The JOSE name of each <see cref="JwsAlgorithm"/>: the <c>alg</c> header value a client signs
/// with, and the list a <c>badSignatureAlgorithm</c> problem offers it (RFC 8555 §6.2).
/// </summary>
/// <remarks>
/// <para>
/// The one place a name is written, so that what is parsed and what is advertised cannot drift
/// apart. The names are not the enum members' identifiers: a JOSE name such as <c>ML-DSA-65</c> is
/// not a valid C# identifier, so a new algorithm adds a member and a row here. Which algorithms
/// are accepted is decided by the release, never by a setting (ADR 0113).
/// </para>
/// <para>
/// Each row also names the key algorithm that signs with it, so that what this host's
/// cryptography can verify decides what is accepted, as it does for a CSR: ML-DSA only where CNG
/// has post-quantum support. An algorithm the host cannot verify is neither advertised nor
/// accepted.
/// </para>
/// </remarks>
public static class JwsAlgorithms
{
    /// <summary>Every algorithm this release knows, with its name and the key algorithm that signs with it, in the order they are advertised.</summary>
    private static readonly (JwsAlgorithm Algorithm, string Name, KeyAlgorithm Key)[] s_table =
    [
        (JwsAlgorithm.RS256, "RS256", KeyAlgorithm.Rsa),
        (JwsAlgorithm.ES256, "ES256", KeyAlgorithm.EcdsaP256),
        (JwsAlgorithm.ES384, "ES384", KeyAlgorithm.EcdsaP384),
        (JwsAlgorithm.ES512, "ES512", KeyAlgorithm.EcdsaP521),
        (JwsAlgorithm.MlDsa44, "ML-DSA-44", KeyAlgorithm.MlDsa44),
        (JwsAlgorithm.MlDsa65, "ML-DSA-65", KeyAlgorithm.MlDsa65),
        (JwsAlgorithm.MlDsa87, "ML-DSA-87", KeyAlgorithm.MlDsa87),
    ];

    private static readonly Dictionary<string, JwsAlgorithm> s_byName =
        s_table.ToDictionary(entry => entry.Name, entry => entry.Algorithm, StringComparer.Ordinal);

    private static readonly Dictionary<JwsAlgorithm, (string Name, KeyAlgorithm Key)> s_byAlgorithm =
        s_table.ToDictionary(entry => entry.Algorithm, entry => (entry.Name, entry.Key));

    /// <summary>The names of every algorithm this release knows, in the order a <c>badSignatureAlgorithm</c> problem lists them.</summary>
    public static IReadOnlyList<string> Names { get; } = [.. s_table.Select(entry => entry.Name)];

    /// <summary>
    /// The names of the algorithms accepted on a host that can verify what <paramref name="support"/>
    /// says, in the order of <see cref="Names"/>: what a <c>badSignatureAlgorithm</c> problem lists.
    /// </summary>
    public static IReadOnlyList<string> NamesAcceptedWith(IKeyAlgorithmSupport support) =>
        [.. s_table.Where(entry => support.CanVerify(entry.Key)).Select(entry => entry.Name)];

    /// <summary>Whether a signature made with the algorithm can be verified on a host that can verify what <paramref name="support"/> says.</summary>
    public static bool IsAcceptedWith(JwsAlgorithm algorithm, IKeyAlgorithmSupport support) =>
        support.CanVerify(s_byAlgorithm[algorithm].Key);

    /// <summary>The algorithm an <c>alg</c> header names, compared exactly as RFC 7515 §4.1.1 has it (case-sensitive).</summary>
    /// <returns>Whether the name is one of the algorithms this release knows.</returns>
    public static bool TryParse(string name, out JwsAlgorithm algorithm) => s_byName.TryGetValue(name, out algorithm);

    /// <summary>The <c>alg</c> header value of an algorithm.</summary>
    public static string NameOf(JwsAlgorithm algorithm) => s_byAlgorithm[algorithm].Name;
}
