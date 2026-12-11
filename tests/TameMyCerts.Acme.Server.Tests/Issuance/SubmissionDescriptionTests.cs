using Microsoft.Extensions.Logging.Abstractions;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Issuance;

/// <summary>
/// The description of a submission at its own interface: the request attributes and the
/// Validation description of Audit Event 2000 come from one read of the valid Challenges and
/// agree, and the Predecessor Certificate's serial number goes into the attributes.
/// </summary>
public sealed class SubmissionDescriptionTests : IDisposable
{
    private static readonly DateTime s_now = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private readonly TestDatabaseConnection _database = TestDatabaseConnection.Open();
    private readonly AcmeUrls _urls = new(Microsoft.Extensions.Options.Options.Create(new AcmeServerOptions { BaseUrl = AcmeServerHarness.BaseUrl }));

    public void Dispose() => _database.Dispose();

    private static Authorization AuthorizationOf(string id, string name, string? validatedBy) => new()
    {
        CreatedAtUtc = s_now,
        Id = id,
        AccountId = "account-1",
        IdentifierType = IdentifierType.Dns,
        IdentifierValue = name,
        Status = AuthorizationStatus.Valid,
        ExpiresAtUtc = s_now + Authorization.ValidLifetime,
        Challenges = validatedBy is null
            ? []
            : [new Challenge { CreatedAtUtc = s_now, Id = "challenge-" + id, AuthorizationId = id, Type = validatedBy, Token = Challenge.NewToken(), Status = ChallengeStatus.Valid }],
    };

    private async Task<(Order Order, Account Account, SubmissionDescription Description)> ArrangeAsync(AcmeDbContext context, string? replaces)
    {
        _database.CreateSchema(context);
        Account account = new() { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = s_now, LastSeenAtUtc = s_now };
        Order order = new()
        {
            Id = "order-1",
            AccountId = account.Id,
            IdentifierSetHash = TestHashes.LowercaseHex("hash"),
            Authorizations =
            [
                AuthorizationOf("authorization-1", "a.example.test", "dns-01"),
                AuthorizationOf("authorization-2", "b.example.test", "http-01"),
                AuthorizationOf("authorization-3", "c.example.test", validatedBy: null),
            ],
            Replaces = replaces,
            CreatedAtUtc = s_now,
            ExpiresAtUtc = s_now + Order.Lifetime,
        };
        context.Accounts.Add(account);
        context.Orders.Add(order);
        await context.SaveChangesAsync(TestContext.Current.CancellationToken);

        SubmissionDescription description = new(
            new ChallengeStore(context),
            _urls,
            new StaticOptionsMonitor<IssuanceOptions>(new()),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance));

        return (order, account, description);
    }

    [Fact]
    public async Task The_attributes_and_the_Validation_description_are_built_from_the_same_valid_Challenges()
    {
        await using AcmeDbContext context = _database.NewContext();
        (Order order, Account account, SubmissionDescription description) = await ArrangeAsync(context, replaces: null);

        DescribedSubmission described = await description.DescribeAsync(
            order, account, new RequestOrigin("203.0.113.10", "certbot/2.9.0"), TestContext.Current.CancellationToken);

        // Per name in the Audit Event, the distinct types in the attribute: the same three answers.
        Assert.Equal($"dns-01=1 http-01=2 {SubmissionAttributes.UnknownChallengeType}=3", described.Validation);
        Assert.Equal(
            [
                $"{RequestAttributeNames.Account}:{_urls.Account(account.Id)}",
                $"{RequestAttributeNames.Order}:{_urls.Order(order.Id)}",
                $"{RequestAttributeNames.Validations}:dns-01,http-01,{SubmissionAttributes.UnknownChallengeType}",
            ],
            described.Attributes
                .Where(attribute => attribute.Name is RequestAttributeNames.Account or RequestAttributeNames.Order or RequestAttributeNames.Validations)
                .Select(attribute => attribute.Line));
        Assert.DoesNotContain(described.Attributes, attribute => attribute.Name == RequestAttributeNames.Replaces);
    }

    [Fact]
    public async Task The_Predecessor_Certificate_s_serial_number_goes_into_the_attributes()
    {
        await using AcmeDbContext context = _database.NewContext();
        (Order order, Account account, SubmissionDescription description) = await ArrangeAsync(context, replaces: "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE");

        DescribedSubmission described = await description.DescribeAsync(
            order, account, new RequestOrigin("203.0.113.10", "certbot/2.9.0"), TestContext.Current.CancellationToken);

        RequestAttributeEntry replaces = Assert.Single(described.Attributes, attribute => attribute.Name == RequestAttributeNames.Replaces);
        Assert.Equal("0087654321", replaces.Value);
    }
}
