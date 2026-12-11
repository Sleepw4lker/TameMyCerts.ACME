using System.Net;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A finalize whose CSR is for an RSA key anyone can factor (RFC 8555 §7.4, badCSR): refused before
/// anything reaches the Certification Authority, which would certify such a key. Which weaknesses
/// are found, and how the CSR reading words them, is the Domain's to test.
/// </summary>
public sealed class CsrWeakRsaKeyTests
{
    private const string DnsName = "www.example.test";

    [Theory]
    [InlineData("Fermat", "has two prime factors close enough together to be found by Fermat's method")]
    [InlineData("ROCA", "has the structure of a key from a generator with the ROCA flaw (CVE-2017-15361), which can be factored")]
    [InlineData("small prime", "has the small prime factor 3")]
    public async Task A_finalize_whose_CSR_key_anyone_can_factor_is_badCSR_before_the_Certification_Authority(string vector, string weakness)
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        byte[] csr = WeakRsaKeys.SigningRequest(
            vector switch
            {
                "Fermat" => WeakRsaKeys.FermatWeak(),
                "ROCA" => WeakRsaKeys.RocaWeak(),
                _ => WeakRsaKeys.SmallPrimeFactorKey(3),
            },
            DnsName);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badCSR","detail":"The modulus of the CSR's RSA key {{weakness}}; generate a new key.","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }
}
