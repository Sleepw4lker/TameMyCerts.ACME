namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// What the request pipeline learns about a request as it goes, kept on the request itself for
/// the Diagnostic Log lines written after the fact.
/// </summary>
internal static class AcmeRequestContext
{
    private const string AccountKey = "TameMyCerts.Acme.AccountId";

    /// <summary>Remembers the Account whose key signed the request, once its JWS has verified.</summary>
    public static void RememberAccount(HttpContext context, string accountId) => context.Items[AccountKey] = accountId;

    /// <summary>The Account whose key signed the request, or null when none has verified.</summary>
    public static string? AccountOf(HttpContext context) => context.Items.TryGetValue(AccountKey, out object? value) ? (string?)value : null;
}
