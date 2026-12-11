using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>
/// What a registration of a key came to: the Account the key is, and whether this registration
/// created it (<paramref name="Created"/> true) or lost the race at the insert to another one that
/// registered the same key first, whose Account it is handed.
/// </summary>
public readonly record struct AccountCreation(Account Account, bool Created);
