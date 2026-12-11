namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// The public key of one JWK key type (<c>kty</c>): what <see cref="AccountKey"/> needs from a key
/// once it has been read. Each key type is one subclass with its own reading, canonical form
/// (RFC 7638 §3.2 names the required members per key type) and verification, so that a new key
/// type is one new class and one entry in <see cref="AccountKey"/>'s table of readers.
/// </summary>
internal abstract class JwkPublicKey
{
    /// <summary>The one JWS algorithm this key may be used with.</summary>
    public abstract JwsAlgorithm Algorithm { get; }

    /// <summary>The JWK with only the members RFC 7638 requires for its key type, in lexicographic order, with no whitespace.</summary>
    public abstract string CanonicalJwk { get; }

    /// <summary>The private members the key type defines, which a public JWK must not carry with a value.</summary>
    public abstract IReadOnlyList<string> PrivateMembers { get; }

    /// <summary>Verifies a JWS signature over its signing input, in the format RFC 7518 prescribes for <see cref="Algorithm"/>.</summary>
    public abstract bool Verify(ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature);

    /// <summary>The key as a DER SubjectPublicKeyInfo.</summary>
    public abstract byte[] ExportSubjectPublicKeyInfo();
}
