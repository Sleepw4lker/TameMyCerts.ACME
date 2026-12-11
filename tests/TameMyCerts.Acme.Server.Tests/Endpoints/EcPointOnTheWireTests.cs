using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// An EC public key that is not a point of its curve, or that writes a coordinate at or above the
/// field prime, sent where a client sends a key: as the Account key of newAccount (RFC 8555 §7.3,
/// badPublicKey) and inside the CSR of a finalize (§7.4, badCSR). Neither creates anything, and the
/// CSR never reaches the Certification Authority.
/// </summary>
public sealed class EcPointOnTheWireTests
{
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Theory]
    [InlineData("not on curve")]
    [InlineData("x + p")]
    public async Task A_newAccount_whose_jwk_is_not_a_point_of_its_curve_is_badPublicKey_and_creates_no_Account(string point)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string before = await DatabaseState.OfAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"termsOfServiceAgreed":true}""",
            TestContext.Current.CancellationToken,
            request => request.JwkJson = Jwk(point));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"The point is not on curve 'P-256'.","status":400}""",
            response.Body);
        Assert.Null(response.Location);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("P-384", "not on curve")]
    [InlineData("P-521", "x + p")]
    public async Task A_finalize_whose_CSR_key_is_not_a_point_of_its_curve_is_badCSR_before_the_Certification_Authority(string curve, string point)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using var key = ECDsa.Create(curve is "P-384" ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521);
        ECParameters parameters = key.ExportParameters(false);
        byte[] honest = [0x04, .. parameters.Q.X!, .. parameters.Q.Y!];
        byte[] replacement = point is "not on curve"
            ? [0x04, .. parameters.Q.X!, .. parameters.Q.Y![..^1], (byte)(parameters.Q.Y![^1] ^ 0x01)]
            : [0x04, .. FieldPrimeCoordinates.Raised(curve, parameters.Q.X!), .. parameters.Q.Y!];
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, DnsName);

        // The point is written verbatim in the SubjectPublicKeyInfo; same length, so the DER stays sound.
        int at = csr.AsSpan().IndexOf(honest);
        Assert.True(at > 0);
        replacement.CopyTo(csr, at);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            FinalizationTests.BadCsr("The CSR's public key is not a well-formed key of its algorithm. Its point must be an uncompressed point on its curve."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    /// <summary>A P-256 JWK that is no key: a generated key's y off by one, or the point with x = 5 written as 5 + p.</summary>
    private static string Jwk(string point)
    {
        byte[] x;
        byte[] y;

        if (point is "not on curve")
        {
            using var real = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters parameters = real.ExportParameters(false);
            x = parameters.Q.X!;
            y = [.. parameters.Q.Y![..^1], (byte)(parameters.Q.Y![^1] ^ 0x01)];
        }
        else
        {
            (_, _, x, y) = FieldPrimeCoordinates.Point("P-256", "x + p");
        }

        return $$"""{"kty":"EC","crv":"P-256","x":"{{Base64Url.EncodeToString(x)}}","y":"{{Base64Url.EncodeToString(y)}}"}""";
    }
}
