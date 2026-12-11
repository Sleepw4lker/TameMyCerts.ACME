using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Seeded mutations of the CSR a finalize request carries (RFC 8555 §7.4): of its bytes as sent,
/// and of its CertificationRequestInfo signed again by its key, which any client can do. Whatever
/// the CSR has become, the answer is never a server error, a refused CSR leaves the Order as it was,
/// and the Certification Authority only ever receives a CSR that the platform loads with its
/// signature verified and whose names are exactly the Order's.
/// </summary>
public sealed class FinalizationMutationTests
{
    private const string DnsName = "www.example.test";
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    private static readonly HashSet<string> s_orderNames = ["dns:" + DnsName];

    [Fact]
    public async Task A_mutated_CSR_never_causes_a_server_error_and_reaches_the_CA_only_naming_exactly_the_Order()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer").ForRsa())
            .WithSetting("Acme:RateLimiting:Enabled", "false");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);

        // A key that is the same on every run and signs deterministically, so every CSR is too.
        using var key = RSA.Create(WeakRsaKeys.FermatResistantNeighbours());
        // It asks for an extended key usage, so that its extension is mutated too (#997).
        byte[] sample = CertificateSigningRequests.WithCommonNameAndExtendedKeyUsages(key, [ServerAuthentication], DnsName);
        byte[] info = ResignedSigningRequest.InfoOf(sample);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        string state = await DatabaseState.OfAsync(harness, cancellationToken);
        MutationFindings findings = new();
        int accepted = 0;

        IEnumerable<Mutation> mutations = Mutator.Bytes(sample, 9126, 30)
            .Concat(Mutator.Truncations(sample, 4))
            .Concat(Mutator.DerLengths(sample, 9127, 20))
            .Concat(Mutator.Bytes(info, 9128, 50).Select(inner => ResignedSigningRequest.Of(inner, info, key)))
            .Concat(Mutator.DerLengths(info, 9129, 40).Select(inner => ResignedSigningRequest.Of(inner, info, key)));

        foreach (Mutation mutation in mutations)
        {
            byte[] mutated = mutation.Apply(sample);
            int submissions = harness.CertificationAuthorityClient.Submissions.Count;
            AcmeResponse response = await client.FinalizeAsync(order, mutated, cancellationToken);

            await findings.CheckAsync(mutation, mutated, async () =>
            {
                if ((int)response.StatusCode >= 500)
                {
                    return $"answered {(int)response.StatusCode}: {response.Body}";
                }

                string before = state;
                bool submitted = harness.CertificationAuthorityClient.Submissions.Count != submissions;

                if (!response.Response.IsSuccessStatusCode)
                {
                    state = await DatabaseState.OfAsync(harness, cancellationToken);

                    return submitted || state != before ? $"refused the CSR with {response.Body} and still changed state or submitted it" : null;
                }

                accepted++;
                order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
                state = await DatabaseState.OfAsync(harness, cancellationToken);

                if (!submitted || !harness.CertificationAuthorityClient.Submissions[^1].CertificateSigningRequestDer.AsSpan().SequenceEqual(mutated))
                {
                    return "accepted the CSR without submitting exactly that CSR";
                }

                return ReferenceNames.OfSigningRequest(mutated) is IReadOnlySet<string> names && names.SetEquals(s_orderNames)
                    ? null
                    : "submitted a CSR whose names, as the platform reads them, are not exactly the Order's";
            });
        }

        findings.AssertNone(minimum: 135);

        // A re-signed mutation that leaves the names alone, in the common name's spelling say, is
        // issued: the run reached the Certification Authority, not only the refusals before it.
        Assert.InRange(accepted, 1, MutationRun.Current.Scaled(30));
    }
}
