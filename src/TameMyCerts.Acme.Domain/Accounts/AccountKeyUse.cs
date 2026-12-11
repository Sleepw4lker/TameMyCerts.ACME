namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// What a JWK is read for, which decides the floors a key type holds it to. The key types that
/// have none, such as EC, ignore it.
/// </summary>
internal enum AccountKeyUse
{
    /// <summary>A key that becomes, or stands for, an Account key: every floor applies.</summary>
    Account,

    /// <summary>A certificate's key signing a revocation (RFC 8555 §7.6): it can only revoke, so only what its algorithm can sign with at all is required.</summary>
    Certificate,

    /// <summary>A stored Account key read back: it was checked when it became one, so the checks that depend on more than its form are not repeated.</summary>
    Stored,
}
