namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>The addresses of an ACME Server a Validation test runs against.</summary>
internal sealed class StubServerUrls(string baseUrl = "https://acme.contoso.test/") : IServerUrls
{
    public string Base { get; } = baseUrl;

    public string AccountHashPrefix => Base + "acme/account-hash/";

    public string Account(string accountId) => Base + "acme/account/" + accountId;
}
