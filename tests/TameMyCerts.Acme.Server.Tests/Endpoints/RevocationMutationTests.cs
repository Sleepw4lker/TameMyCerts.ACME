using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Seeded mutations of the certificate a revokeCert request carries (RFC 8555 §7.6): of its bytes
/// as sent, and of its TBSCertificate signed again by the certificate's own key, which any client
/// holding it can do. The requests are signed by the Account that ordered the certificate and by
/// the certificate's key in turn, the two signers entitled to revoke it. Whatever the certificate has
/// become, the answer is never a server error, nothing is revoked at the Certification Authority,
/// and the database is as it was.
/// </summary>
public sealed class RevocationMutationTests
{
    internal const string DnsName = "www.example.test";
    internal const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    [Fact]
    public async Task A_mutated_certificate_never_causes_a_server_error_and_is_never_revoked()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer").ForRsa())
            .WithSetting("Acme:RateLimiting:Enabled", "false");
        using AcmeTestClient owner = new(harness);
        using var key = RSA.Create(WeakRsaKeys.FermatResistantNeighbours());
        X509Certificate2 certificate = await owner.ObtainCertificateAsync(harness, key, cancellationToken, DnsName);
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromRsa(key));
        byte[] sample = certificate.RawData;
        byte[] tbs = ResignedCertificate.TbsOf(sample);
        string state = await DatabaseState.OfAsync(harness, cancellationToken);
        MutationFindings findings = new();

        IEnumerable<Mutation> mutations = Mutator.Bytes(sample, 111931, 40)
            .Concat(Mutator.Truncations(sample, 4))
            .Concat(Mutator.DerLengths(sample, 111932, 30))
            .Concat(Mutator.Bytes(tbs, 111933, 40).Select(inner => ResignedCertificate.Of(inner, tbs, key)))
            .Concat(Mutator.DerLengths(tbs, 111934, 30).Select(inner => ResignedCertificate.Of(inner, tbs, key)))
            .Concat(CertificateExtensionEdits.Structural(tbs).Select(inner => ResignedCertificate.Of(inner, tbs, key)));

        foreach (Mutation mutation in mutations)
        {
            byte[] mutated = mutation.Apply(sample);

            // An overwrite with the octet already there changes nothing, and the certificate
            // itself is meant to be revoked.
            if (mutated.AsSpan().SequenceEqual(sample))
            {
                continue;
            }

            AcmeTestClient signer = mutation.Iteration % 2 is 0 ? owner : holder;
            AcmeResponse response = await signer.PostAsync(RevokeCertUrl, Payload(mutated), cancellationToken);

            await findings.CheckAsync(mutation, mutated, async () =>
            {
                if ((int)response.StatusCode >= 500)
                {
                    return $"answered {(int)response.StatusCode}: {response.Body}";
                }

                if (response.Response.IsSuccessStatusCode || harness.CertificationAuthorityClient.Revocations.Count is not 0)
                {
                    return $"revoked a certificate it did not issue, answering {(int)response.StatusCode}";
                }

                return await DatabaseState.OfAsync(harness, cancellationToken) == state
                    ? null
                    : $"refused the certificate with {response.Body} and still changed state";
            });
        }

        findings.AssertNone(minimum: 170);

        // The certificate itself is revoked: the requests reached the revocation, not a refusal
        // in front of it.
        AcmeResponse revoked = await owner.PostAsync(RevokeCertUrl, Payload(sample), cancellationToken);
        Assert.True(revoked.Response.IsSuccessStatusCode, revoked.Body);
        Assert.Single(harness.CertificationAuthorityClient.Revocations);
    }

    internal static string Payload(byte[] certificate) =>
        $$"""{"certificate":"{{Base64Url.EncodeToString(certificate)}}"}""";
}
