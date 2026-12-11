using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Server.Protocol.Jws;

/// <summary>
/// A request whose signature, nonce and URL have all checked out.
/// </summary>
/// <param name="Key">The key that signed it.</param>
/// <param name="Account">The Account the key belongs to, when the request named one by <c>kid</c>.</param>
/// <param name="Payload">The decoded payload. Empty for a POST-as-GET.</param>
public sealed record VerifiedJws(AccountKey Key, Account? Account, string Payload);
