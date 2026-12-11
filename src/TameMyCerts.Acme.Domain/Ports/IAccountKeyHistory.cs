namespace TameMyCerts.Acme.Domain.Ports;

/// <summary>
/// Reads the Account Key History: every key an Account has used, which draft-ietf-acme-dns-persist
/// requires a standing record to be checked against.
/// </summary>
public interface IAccountKeyHistory
{
    /// <summary>
    /// The thumbprints of every key the Account has used, each once and in no particular order: an
    /// Account that returned to an earlier key has that key in its history twice, and the read is
    /// bounded by the keys and not by the rollovers. Empty for an identifier that names no Account.
    /// </summary>
    /// <param name="accountId">The Account's opaque identifier.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    Task<IReadOnlyList<string>> DistinctThumbprintsAsync(string accountId, CancellationToken cancellationToken);
}
