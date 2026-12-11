using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Orders;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Orders;

/// <summary>
/// Order admission at its own interface: an admitted Order says whether it is exempt and which
/// Issuance Record it renews, and placing one that finds its Renewal Exemption granted meanwhile
/// counts it after all (ADR 0049). The newOrder limit allows one Order a window here.
/// </summary>
public sealed class OrderAdmissionTests
{
    private const string DnsName = "www.example.test";
    private const string Address = "192.0.2.1";

    private static readonly Identifier[] s_identifiers = [new(IdentifierType.Dns, DnsName)];

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1");

    [Fact]
    public async Task An_Order_for_names_the_Account_holds_no_certificate_for_is_admitted_counted()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        OrderAdmissionResult admitted = await AdmitAsync(scope, client.AccountId);

        Assert.True(admitted.IsAdmitted);
        Assert.False(admitted.Admission.IsExempt);
        Assert.Null(admitted.Admission.Renewed);
        Assert.Null(admitted.Problem);
    }

    [Fact]
    public async Task An_Order_the_newOrder_limit_refuses_is_not_admitted()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        await AdmitAsync(scope, client.AccountId);
        OrderAdmissionResult refused = await AdmitAsync(scope, client.AccountId);

        Assert.False(refused.IsAdmitted);
        Assert.Null(refused.Admission);
        Assert.Equal(AcmeProblemTypes.RateLimited, refused.Problem.Type);
    }

    [Fact]
    public async Task An_Order_for_the_Identifier_set_of_a_certificate_the_Account_holds_is_admitted_exempt_and_names_its_Issuance_Record()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        IssuanceRecord held = await ObtainAsync(harness, client);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        OrderAdmissionResult admitted = await AdmitAsync(scope, client.AccountId);

        Assert.True(admitted.IsAdmitted);
        Assert.True(admitted.Admission.IsExempt);
        Assert.Equal(held.Id, admitted.Admission.Renewed.Id);
    }

    [Fact]
    public async Task Of_two_exempt_Orders_renewing_one_certificate_the_one_placed_second_is_counted_and_refused_once_the_newOrder_limit_is_spent()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);
        await using AsyncServiceScope first = harness.Services.CreateAsyncScope();
        await using AsyncServiceScope second = harness.Services.CreateAsyncScope();
        OrderAdmissionResult firstAdmitted = await AdmitAsync(first, client.AccountId);
        OrderAdmissionResult secondAdmitted = await AdmitAsync(second, client.AccountId);

        AcmeProblem? firstPlaced = await PlaceAsync(first, firstAdmitted, client.AccountId);
        AcmeProblem? secondPlaced = await PlaceAsync(second, secondAdmitted, client.AccountId);

        Assert.True(firstAdmitted.Admission!.IsExempt);
        Assert.True(secondAdmitted.Admission!.IsExempt);
        Assert.Null(firstPlaced);
        Assert.Equal(AcmeProblemTypes.RateLimited, Assert.IsType<AcmeProblem>(secondPlaced).Type);
    }

    private static async Task<IssuanceRecord> ObtainAsync(AcmeServerHarness harness, AcmeTestClient client)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();
        using X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return Assert.IsType<IssuanceRecord>(await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindByCertificateThumbprintAsync(IssuedCertificate.ThumbprintOf(certificate), TestContext.Current.CancellationToken));
    }

    private static async Task<OrderAdmissionResult> AdmitAsync(AsyncServiceScope scope, string accountId)
    {
        Account account = Assert.IsType<Account>(await scope.ServiceProvider
            .GetRequiredService<AccountStore>()
            .FindByIdAsync(accountId, TestContext.Current.CancellationToken));

        return await scope.ServiceProvider
            .GetRequiredService<OrderAdmission>()
            .AdmitAsync(account, s_identifiers, null, new RequestOrigin(Address, "test"), Address, TestContext.Current.CancellationToken);
    }

    private static Task<AcmeProblem?> PlaceAsync(AsyncServiceScope scope, OrderAdmissionResult admitted, string accountId)
    {
        DateTime now = scope.ServiceProvider.GetRequiredService<TimeProvider>().GetUtcNow().UtcDateTime;
        Order order = new()
        {
            Id = OpaqueIdentifier.New(),
            AccountId = accountId,
            IdentifierSetHash = Identifier.SetHash(s_identifiers),
            CreatedAtUtc = now,
            ExpiresAtUtc = now + Order.Lifetime,
        };

        return scope.ServiceProvider
            .GetRequiredService<OrderAdmission>()
            .PlaceAsync(Assert.IsType<Admission>(admitted.Admission), order, TestContext.Current.CancellationToken);
    }
}
