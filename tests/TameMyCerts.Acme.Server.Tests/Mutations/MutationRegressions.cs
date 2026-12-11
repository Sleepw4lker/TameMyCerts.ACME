using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Server.Tests.Endpoints;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Server.Tests.Protocol;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Mutations;

/// <summary>
/// The regression entries kept over HTTP: inputs a seeded mutation run reported as a finding, here
/// or in the Domain and Validation tests, sent to the ACME Server after their fix so that the defect
/// cannot come back unseen at the endpoint either. An entry holds the mutated bytes as the failure
/// message gave them, in base64, with the suite, seed and iteration that produced them and the
/// issue that fixed the defect, and asserts the answer the fix established. A finding that only
/// reproduces on what the ACME Server issued during the test, whose bytes differ every run, is
/// written as the edit the seeded run made instead.
/// <c>docs/contributing.md</c> ("The test tiers") says how a finding becomes an entry here.
/// </summary>
public sealed class MutationRegressions
{
    [Theory]
    // The CSR findings over HTTP: CertificateSigningRequestMutationTests (Domain tests), seed 9115,
    // iteration 21, an RSAPublicKey whose INTEGER length runs past the buffer, and seed 9117,
    // iteration 71, a subject whose common name runs past its SET, re-signed so it verifies.
    // Reported in #928, fixed by #940.
    [InlineData("MIICpDCCAYwCAQAwGzEZMBcGA1UEAxMQd3d3LmV4YW1wbGUudGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCgoEBAJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAElrAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMHkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAlba5MCAwEAAaBEMEIGCSqGSIb3DQEJDjE1MDMwMQYDVR0RBCowKIIQd3d3LmV4YW1wbGUudGVzdIIOKi5leGFtcGxlLnRlc3SHBMAAAgowDQYJKoZIhvcNAQELBQADggEBACjEnVwvpGeKWbAzkB3pdtPBb84RCWLOhVEmXqgsO6ftZdfM9VOS810ODVOBGj0uZXvWdZ/ILRVHCD8dqtsmhu+HnBKIbqfBGyCGc4/3yTFIjOT6DAgu3oRttMV5iJUTsMdekdoQBX5eQkQa5T4E/kFUDtwWON6cRC4EZftYEfelf7uM8eU6475VQmCBEKLfNDkEd21a8HAfern8PxzgFzM/QqUPfMIY4whuVg4okaqkXR1sq9Lw6uXJDqfBQfwliWgtF6wsRpJqGtCtdB7b7F5lSt3KDH4GxhEBwKSdMndsOzxBBz7yEWvHfQYt02tQnx7c/XWwmwJYNyd3cuslZx0=", "The CSR's public key is not a well-formed key of its algorithm.")]
    [InlineData("MIICpDCCAYwCAQAwGzEZMBcGA1UEAxMid3d3LmV4YW1wbGUudGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAElrAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMHkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAlba5MCAwEAAaBEMEIGCSqGSIb3DQEJDjE1MDMwMQYDVR0RBCowKIIQd3d3LmV4YW1wbGUudGVzdIIOKi5leGFtcGxlLnRlc3SHBMAAAgowDQYJKoZIhvcNAQELBQADggEBAIDwLgJHa2K6aO4ZxZcdagFe+NMHsGE030dTKBcZdUdRObmU6kfm5jwG6gb7yq5Jo8wtJEs7XCFKbmkUCaNrOffQEdwhv4YPMnl5ylfsXD6gj90olmbKcnm4SRT7W9/+4qxU+O/3iWN2S85XpwrTCFypYucMOUPtSaVllFhNIGacYKXKKs6UeoCevqU9n5wa4rLbmCUPQxdBC/6n9w7GKN6eGCgbNEhamL1YCqAPuftwc8HlrBHuPYdHwFJg0xSC9B2EQZ8hjbSP+Uncxlw12g5ydDwAGYlWw5mjtxXFU0C1X1zhj9NxygD4WWMEpHk7cUCg5DXMWwU/6pf89x89FqE=", "The CSR's subject is not a well-formed distinguished name.")]
    public async Task A_CSR_whose_key_or_subject_is_not_DER_is_badCSR_not_a_server_error(string base64, string detail)
    {
        using AcmeServerHarness harness = FinalizationTests.Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", FinalizationTests.DnsName));

        AcmeResponse refused = await client.FinalizeAsync(order, Convert.FromBase64String(base64), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(FinalizationTests.BadCsr(detail), refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_certificate_with_an_extension_whose_identifier_is_not_an_OID_is_refused_without_a_server_error()
    {
        // What the seeded runs of DerCertificateMutationTests (seed 111901, iteration 73) and
        // ValidationCertificateMutationTests (seed 111921, iteration 83) found, reported by #1157
        // and fixed by #1167 (#1155): the last octet of an extension's OBJECT IDENTIFIER
        // overwritten with 0xA0, which leaves its last arc unterminated. The platform loads the
        // certificate and then throws ArgumentException when its extensions are read.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer").ForRsa());
        using AcmeTestClient owner = new(harness);
        using var key = RSA.Create(WeakRsaKeys.FermatResistantNeighbours());
        X509Certificate2 certificate = await owner.ObtainCertificateAsync(harness, key, cancellationToken, RevocationMutationTests.DnsName);
        byte[] tbs = ResignedCertificate.TbsOf(certificate.RawData);
        int at = tbs.AsSpan().IndexOf((ReadOnlySpan<byte>)[0x06, 0x03, 0x55, 0x1D, 0x23]);
        tbs[at + 4] = 0xA0;

        AcmeResponse response = await owner.PostAsync(
            RevocationMutationTests.RevokeCertUrl,
            RevocationMutationTests.Payload(ResignedCertificate.Sign(tbs, key)),
            cancellationToken);

        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The 'certificate' member is not a DER encoded X.509 certificate.","status":400}""",
            response.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Theory]
    // PayloadMutationTests (NewOrder), seed 9132: the profile's name with one letter's case
    // flipped, iteration 37 (bit 5 of byte 73) and iteration 43 (bit 5 of byte 82). A profile is
    // matched case-insensitively, as AD CS matches a template's name, and the Order carries the
    // catalog's spelling; the suite's judge compared the two ordinally. Reported and fixed by #1177.
    [InlineData(37, "bit 5 of byte 73 flipped", "eyJpZGVudGlmaWVycyI6W3sidHlwZSI6ImRucyIsInZhbHVlIjoid3d3LmV4YW1wbGUudGVzdCJ9XSwicHJvZmlsZSI6IkFjbUVXZWJTZXJ2ZXIifQ==")]
    [InlineData(43, "bit 5 of byte 82 flipped", "eyJpZGVudGlmaWVycyI6W3sidHlwZSI6ImRucyIsInZhbHVlIjoid3d3LmV4YW1wbGUudGVzdCJ9XSwicHJvZmlsZSI6IkFjbWVXZWJTZXJ2ZVIifQ==")]
    public Task Regression_seed_9132_a_profile_spelled_in_another_case_places_the_Order_for_the_catalogs_spelling(int iteration, string kind, string base64) =>
        PayloadMutationTests.JudgeAsync(PayloadMutationTests.Endpoint.NewOrder, _ => [Mutation.Recorded(9132, iteration, kind, base64)], minimum: 1);

    [Theory]
    // KeyChangeMutationTests' long run, seed 9294 (the OldKey layer's seed 9174 with 'x', the
    // InnerJwk layer's seed 9173 with 'y'), iterations 81 and 620: a zero octet prepended to the
    // decoded coordinate of the oldKey or of the new key. It is the same key, with the same
    // thumbprint, so the honest rollover; the suite's judge compared the coordinates' text.
    // Reported and fixed by #1192. The recorded bodies carry that run's nonce, keys and Account,
    // so the edit is made again on this run's key.
    [InlineData(KeyChangeMutationTests.Layer.OldKey, "x", 81)]
    [InlineData(KeyChangeMutationTests.Layer.OldKey, "x", 620)]
    [InlineData(KeyChangeMutationTests.Layer.InnerJwk, "y", 81)]
    [InlineData(KeyChangeMutationTests.Layer.InnerJwk, "y", 620)]
    public async Task Regression_seed_9294_a_key_whose_coordinate_has_a_zero_octet_prepended_is_rolled_over_to_as_the_honest_rollover(
        KeyChangeMutationTests.Layer layer,
        string coordinate,
        int iteration)
    {
        Mutation prepended = KeyChangeMutationTests.InMember(
            new Mutation(9294, iteration, "0x00 inserted at 0", bytes => [0, .. bytes]),
            coordinate,
            decoded: true);

        (int accepted, _) = await KeyChangeMutationTests.JudgeAsync(layer, _ => [prepended], minimum: 1);

        Assert.Equal(1, accepted);
    }

    [Fact]
    public async Task A_finalize_request_whose_url_has_a_mangled_scheme_is_refused_with_the_url_echoed()
    {
        // What JwsMutationTests' long run met (#1178): the protected header's 'url' with a byte of
        // its scheme overwritten with a space, signed again. The refusal quotes the url the client
        // sent, which the problem disclosure guard took for a path on a drive.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", FinalizationTests.DnsName));
        string finalizeUrl = RawJson.Text(order.Body, "finalize");
        string mangled = "htt s" + finalizeUrl["https".Length..];

        AcmeResponse refused = await client.PostAsync(finalizeUrl, "{}", cancellationToken, jws => jws.Url = mangled);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.StartsWith(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"JWS 'url' ('htt s://acme.example.test/acme/order/""",
            refused.Body,
            StringComparison.Ordinal);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Theory]
    // What KeyChangeMutationTests' long run met (#1178): the 'url' of the inner protected header
    // (InnerHeader, seed 9171) or of the outer one (OuterHeader, seed 9176) cut down to a
    // one-letter scheme, each signed again. The refusal quotes the url the client sent, which the
    // problem disclosure guard took for a path on a drive.
    [InlineData(true, """{"type":"urn:ietf:params:acme:error:malformed","detail":"The inner JWS 'url' ('h://acme.example.test/acme/key-change') does not match the outer JWS 'url' ('https://acme.example.test/acme/key-change').","status":400}""")]
    [InlineData(false, """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"JWS 'url' ('h://acme.example.test/acme/key-change') does not match the request URL ('https://acme.example.test/acme/key-change').","status":403}""")]
    public async Task A_key_rollover_whose_url_has_a_one_letter_scheme_is_refused_with_the_url_echoed(bool inner, string problem)
    {
        const string mangled = "h://acme.example.test/acme/key-change";
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        using var newKey = AcmeSigningKey.Es256();

        AcmeResponse refused = inner
            ? await client.RollKeyAsync(newKey, cancellationToken, configureInner: jws => jws.Url = mangled)
            : await client.RollKeyAsync(newKey, cancellationToken, configureOuter: jws => jws.Url = mangled);

        Assert.Equal(problem, refused.Body);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver));
    }
}
