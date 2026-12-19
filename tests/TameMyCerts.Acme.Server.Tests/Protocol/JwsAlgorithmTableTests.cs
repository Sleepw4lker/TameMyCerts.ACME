using System.Net;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// What a <c>badSignatureAlgorithm</c> problem advertises is what the ACME Server accepts: every
/// name in the table registers an Account when a key of its kind signs with it, so a client that
/// falls back to an advertised algorithm is never refused again.
/// </summary>
public sealed class JwsAlgorithmTableTests
{
    public static TheoryData<string> AdvertisedNames => [.. JwsAlgorithms.Names];

    [Theory]
    [MemberData(nameof(AdvertisedNames))]
    public async Task Every_advertised_algorithm_registers_an_Account(string algorithm)
    {
        Assert.SkipWhen(algorithm.StartsWith("ML-DSA", StringComparison.Ordinal) && !MLDsa.IsSupported, "This host's CNG has no post-quantum support.");
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness, AcmeSigningKey.For(algorithm));

        AcmeResponse response = await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }
}
