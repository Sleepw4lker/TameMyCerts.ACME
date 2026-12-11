using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Seeded mutations of a <c>dns-persist-01</c> record that binds a name to one Account. Reading it
/// never throws, and the Challenge never succeeds for an Account the mutated record does not name:
/// never for another Account, and for the named one only while the record still carries its hashed
/// Account URI and this ACME Server's issuer domain name, and, for a wildcard, the wildcard policy.
/// </summary>
public sealed class DnsPersistRecordMutationTests
{
    private const string Issuer = "acme.contoso.test";
    private const string Prefix = "https://acme.contoso.test/acme/account-hash/";
    private const string Domain = "www.example.test";
    private const string RecordName = "_validation-persist.www.example.test";
    private const string Named = "acct1";
    private const string NamedThumbprint = "tVgqhKPdpEZ1fzJ9XqXlYwQ6MaE1JvYb8bXq0m3zQxE";
    private const string Other = "acct2";
    private const string OtherThumbprint = "u7mR5nSgiY0wCk2pLdA4VhB9eTfXoJrZ1sNq8cW3yHk";

    private static readonly DateTime s_now = new(2026, 10, 19, 12, 0, 0, DateTimeKind.Utc);
    private static readonly IPAddress s_server = IPAddress.Parse("192.0.2.53");
    private static readonly string[] s_issuers = [Issuer];

    [Fact]
    public async Task A_mutated_record_throws_nothing_and_never_authorizes_an_Account_it_does_not_name()
    {
        string accountUri = Hashed(Domain, NamedThumbprint, Named);
        long until = new DateTimeOffset(s_now.AddYears(1), TimeSpan.Zero).ToUnixTimeSeconds();
        string record = $"{Issuer}; accounturi={accountUri}; policy=wildcard; persistUntil={until}";
        byte[] sample = Encoding.UTF8.GetBytes(record);
        MutationFindings findings = new();
        int authorized = 0;

        foreach (Mutation mutation in Mutator.Text(record, 9121, 500))
        {
            byte[] mutated = mutation.Apply(sample);
            string text = Encoding.UTF8.GetString(mutated);

            await findings.CheckAsync(mutation, mutated, async () =>
            {
                if (DnsPersistRecord.Read(text, s_issuers, out DnsPersistRecord? read, out _) is DnsPersistRecordKind.Readable
                    && !text.Contains(read!.AccountUri, StringComparison.Ordinal))
                {
                    return $"read the Account URI '{read.AccountUri}', which the record does not carry";
                }

                bool names = text.Contains(accountUri, StringComparison.Ordinal) && text.Contains(Issuer, StringComparison.Ordinal);

                if (await SucceedsAsync(text, Named, NamedThumbprint, Domain))
                {
                    authorized++;

                    if (!names)
                    {
                        return "authorized the Account although the record no longer names it or this ACME Server";
                    }
                }

                if (await SucceedsAsync(text, Named, NamedThumbprint, "*." + Domain) && !(names && text.Contains("wildcard", StringComparison.OrdinalIgnoreCase)))
                {
                    return "authorized a wildcard although the record no longer carries the wildcard policy";
                }

                return await SucceedsAsync(text, Other, OtherThumbprint, Domain) || await SucceedsAsync(text, Other, OtherThumbprint, "*." + Domain)
                    ? "authorized an Account the record does not name"
                    : null;
            });
        }

        findings.AssertNone(minimum: 500);

        // Mutations that leave the record intact for the Account it names show the run reached the
        // validator's success path, not only its refusals.
        Assert.InRange(authorized, 50, MutationRun.Current.Scaled(450));
    }

    private static async Task<bool> SucceedsAsync(string text, string accountId, string thumbprint, string name)
    {
        ValidationOptions settings = new();
        StubServerUrls urls = new("https://acme.contoso.test/");
        StubResolver resolver = new StubResolver()
            .WithZone("example.test", "ns1.example.test", s_server)
            .WithTextRecord(s_server, RecordName, text);
        DnsPersist01ChallengeValidator validator = new(
            resolver,
            ValidationTargets.Policy(settings),
            new KeyHistory(thumbprint),
            new DnsPersistIssuers(new StaticOptionsMonitor(settings), urls, ChallengeOffers.Of(settings, "dns-01", "dns-persist-01")),
            urls,
            new FakeTimeProvider(new DateTimeOffset(s_now)));

        ChallengeValidationOutcome outcome = await validator.ValidateAsync(
            new ChallengeValidationRequest(new Identifier(IdentifierType.Dns, name), "unused", "unused", accountId),
            TestContext.Current.CancellationToken);

        return outcome.Succeeded;
    }

    /// <summary>The value of <c>accounturi</c>, built from the draft's text rather than by the code under test.</summary>
    private static string Hashed(string name, string thumbprint, string accountId)
    {
        byte[] data =
        [
            (byte)name.Length,
            .. Encoding.ASCII.GetBytes(name),
            .. Encoding.ASCII.GetBytes(thumbprint),
            .. Encoding.ASCII.GetBytes("https://acme.contoso.test/acme/account/" + accountId),
        ];

        return Prefix + "sha-256/" + Convert.ToBase64String(SHA256.HashData(data)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private sealed class KeyHistory(string thumbprint) : IAccountKeyHistory
    {
        public Task<IReadOnlyList<string>> DistinctThumbprintsAsync(string id, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<string>>([thumbprint]);
    }
}
