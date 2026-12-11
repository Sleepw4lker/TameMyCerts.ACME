using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Endpoints;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// RFC 8555 §7.3.6: nothing signed by an Account that is no longer valid is honoured, at any
/// resource it can still name by URL. The Account is deactivated (or revoked by an administrator)
/// after it has a certificate, a ready Order with a valid Authorization, and an Order with a
/// Challenge not yet answered; then every resource that takes a <c>kid</c> is asked, and each
/// answers the same 403 and changes nothing. The list of resources is compared with the route
/// table, so a resource added later that takes a <c>kid</c> has to be listed here.
/// </summary>
public sealed class DeactivatedAccountEveryResourceTests
{
    private const string CertifiedName = "certified.example.test";
    private const string ReadyName = "ready.example.test";
    private const string PendingName = "pending.example.test";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    public enum Target
    {
        DirectoryPostAsGet,
        NewNoncePostAsGet,
        AccountPostAsGet,
        AccountOrdersPostAsGet,
        KeyChange,
        NewOrder,
        OrderPostAsGet,
        AuthorizationPostAsGet,
        AuthorizationDeactivation,
        ChallengePostAsGet,
        ChallengeAnswer,
        Finalize,
        CertificatePostAsGet,
        RevokeCertByKid,
    }

    /// <summary>The POST routes that do not take a <c>kid</c>: newAccount takes only an embedded key.</summary>
    private static readonly string[] s_routesWithoutKid = [AcmeEndpoints.NewAccountPattern];

    public static TheoryData<AccountStatus, Target> EveryResource()
    {
        TheoryData<AccountStatus, Target> data = [];

        foreach (AccountStatus status in new[] { AccountStatus.Deactivated, AccountStatus.Revoked })
        {
            foreach (Target target in Enum.GetValues<Target>())
            {
                data.Add(status, target);
            }
        }

        return data;
    }

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Theory]
    [MemberData(nameof(EveryResource))]
    public async Task A_request_signed_by_an_Account_that_is_no_longer_valid_is_refused_and_changes_nothing(AccountStatus status, Target target)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa certificateKey = CertificateSigningRequests.NewKey();
        using ECDsa finalizeKey = CertificateSigningRequests.NewKey();
        using var newAccountKey = AcmeSigningKey.Es256();
        Arranged arranged = await ArrangeAsync(harness, client, certificateKey, cancellationToken);
        await EndAccountAsync(harness, client, status, cancellationToken);
        string before = await DatabaseState.OfAsync(harness, cancellationToken);
        int submissions = harness.CertificationAuthorityClient.Submissions.Count;
        int probes = harness.OutboundHttpProbe.Requests.Count;

        AcmeResponse refused = target switch
        {
            Target.DirectoryPostAsGet => await client.PostAsync(AcmeTestClient.DirectoryUrl, "", cancellationToken),
            Target.NewNoncePostAsGet => await client.PostAsync(AcmeTestClient.NewNonceUrl, "", cancellationToken),
            Target.AccountPostAsGet => await client.PostAsync(client.AccountUrl!, "", cancellationToken),
            Target.AccountOrdersPostAsGet => await client.PostAsync(client.AccountUrl + "/orders", "", cancellationToken),
            Target.KeyChange => await client.RollKeyAsync(newAccountKey, cancellationToken),
            Target.NewOrder => await client.NewOrderAsync(
                """{"identifiers":[{"type":"dns","value":"new.example.test"}]}""",
                cancellationToken),
            Target.OrderPostAsGet => await client.PostAsync(arranged.ReadyOrderUrl, "", cancellationToken),
            Target.AuthorizationPostAsGet => await client.PostAsync(arranged.ValidAuthorizationUrl, "", cancellationToken),
            Target.AuthorizationDeactivation => await client.PostAsync(
                arranged.ValidAuthorizationUrl,
                """{"status":"deactivated"}""",
                cancellationToken),
            Target.ChallengePostAsGet => await client.PostAsync(arranged.PendingChallenge.Url, "", cancellationToken),
            Target.ChallengeAnswer => await client.PostAsync(arranged.PendingChallenge.Url, "{}", cancellationToken),
            Target.Finalize => await client.PostAsync(
                arranged.FinalizeUrl,
                CertificateSigningRequests.Payload(CertificateSigningRequests.WithoutSubject(finalizeKey, ReadyName)),
                cancellationToken),
            Target.CertificatePostAsGet => await client.PostAsync(arranged.CertificateUrl, "", cancellationToken),
            _ => await client.PostAsync(RevokeCertUrl, RevocationPayload(arranged.Certificate), cancellationToken),
        };
        await harness.RunBackgroundCycleAsync(cancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The Account is {{Wording(status)}}.","status":403}""",
            refused.Body);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
        Assert.StartsWith(
            """{"status":"ready",""",
            await client.Http.GetStringAsync(arranged.ReadyOrderUrl, cancellationToken));
        Assert.Contains(
            "\"status\":\"valid\",\"expires\"",
            await client.Http.GetStringAsync(arranged.ValidAuthorizationUrl, cancellationToken));
        Assert.Equal(submissions, harness.CertificationAuthorityClient.Submissions.Count);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Equal(probes, harness.OutboundHttpProbe.Requests.Count);

        // Whoever holds the certificate's key can still revoke it: that route needs no Account.
        using AcmeTestClient keyHolder = new(harness, AcmeSigningKey.FromEcdsa(certificateKey));
        AcmeResponse revoked = await keyHolder.PostAsync(RevokeCertUrl, RevocationPayload(arranged.Certificate), cancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(arranged.Certificate.SerialNumber, Assert.Single(harness.CertificationAuthorityClient.Revocations).SerialNumber);
    }

    [Fact]
    public void Every_route_that_takes_a_kid_is_asked_by_the_theory()
    {
        // A resource added later that reads a 'kid' must be added to the theory, or named here as
        // one that does not take a 'kid'. The fallback takes any method and is no resource.
        using AcmeServerHarness harness = Harness();

        string[] postRoutes =
        [
            .. harness.Services.GetRequiredService<EndpointDataSource>().Endpoints
                .OfType<RouteEndpoint>()
                .Where(endpoint => endpoint.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods.Contains(HttpMethods.Post) == true)
                .Select(endpoint => endpoint.RoutePattern.RawText!)
                .Except(s_routesWithoutKid)
                .Order(StringComparer.Ordinal),
        ];
        string[] asked =
        [
            .. Enum.GetValues<Target>()
                .Select(RouteOf)
                .Distinct()
                .Order(StringComparer.Ordinal),
        ];

        Assert.Equal(asked, postRoutes);
    }

    private static string RouteOf(Target target) => target switch
    {
        Target.DirectoryPostAsGet => AcmeEndpoints.DirectoryPattern,
        Target.NewNoncePostAsGet => AcmeEndpoints.NewNoncePattern,
        Target.AccountPostAsGet => AcmeEndpoints.AccountPattern,
        Target.AccountOrdersPostAsGet => AcmeEndpoints.AccountOrdersPattern,
        Target.KeyChange => AcmeEndpoints.KeyChangePattern,
        Target.NewOrder => AcmeEndpoints.NewOrderPattern,
        Target.OrderPostAsGet => AcmeEndpoints.OrderPattern,
        Target.AuthorizationPostAsGet or Target.AuthorizationDeactivation => AcmeEndpoints.AuthorizationPattern,
        Target.ChallengePostAsGet or Target.ChallengeAnswer => AcmeEndpoints.ChallengePattern,
        Target.Finalize => AcmeEndpoints.FinalizePattern,
        Target.CertificatePostAsGet => AcmeEndpoints.CertificatePattern,
        _ => AcmeEndpoints.RevokeCertPattern,
    };

    /// <summary>
    /// A certificate from one Order, a second Order made ready with its Authorization valid, and a
    /// third Order whose http-01 Challenge is not yet answered.
    /// </summary>
    private static async Task<Arranged> ArrangeAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        ECDsa certificateKey,
        CancellationToken cancellationToken)
    {
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, certificateKey, cancellationToken, CertifiedName);
        string certificateUrl = await client.CertificateUrlAsync(cancellationToken);

        AcmeResponse ready = await client.MakeReadyAsync(harness, cancellationToken, ("dns", ReadyName));

        AcmeResponse pending = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{PendingName}}"}]}""",
            cancellationToken);
        AcmeResponse pendingAuthorization = await client.PostAsync(
            RawJson.Strings(pending.Body, "authorizations").Single(),
            "",
            cancellationToken);

        return new Arranged(
            certificate,
            certificateUrl,
            ready.Location!,
            RawJson.Text(ready.Body, "finalize"),
            RawJson.Strings(ready.Body, "authorizations").Single(),
            AcmeTestClient.ChallengeOf(pendingAuthorization.Body, "http-01"));
    }

    /// <summary>Deactivation through the account resource, as a client does it; revocation directly, as AccountResourceTests arranges it.</summary>
    private static async Task EndAccountAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        AccountStatus status,
        CancellationToken cancellationToken)
    {
        if (status is AccountStatus.Deactivated)
        {
            AcmeResponse deactivated = await client.PostAsync(client.AccountUrl!, """{"status":"deactivated"}""", cancellationToken);
            Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);

            return;
        }

        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        Account account = await database.Accounts.SingleAsync(cancellationToken);
        account.Status = status;
        await database.SaveChangesAsync(cancellationToken);
    }

    private static string Wording(AccountStatus status) =>
        status is AccountStatus.Deactivated ? "deactivated" : "revoked";

    private static string RevocationPayload(X509Certificate2 certificate) =>
        $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""";

    private sealed record Arranged(
        X509Certificate2 Certificate,
        string CertificateUrl,
        string ReadyOrderUrl,
        string FinalizeUrl,
        string ValidAuthorizationUrl,
        AcmeChallenge PendingChallenge);
}
