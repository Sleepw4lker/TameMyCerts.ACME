using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The CSR names exactly the Order's Identifiers, or nothing is submitted (RFC 8555 §7.4): the
/// spellings of a name that are not an Identifier (a trailing dot, an invalid A-label, a U-label,
/// a misplaced wildcard), a wildcard on one side only and a strict subset of the Order are each
/// refused as badCSR, with the Order left ready and the database as it was. newOrder refuses the
/// same spellings as rejectedIdentifier, and an IPv6 address written non-canonically is the
/// Identifier its canonical spelling is.
/// </summary>
public sealed class CsrIdentifierBindingTests
{
    private const string DnsName = "www.example.test";
    private const string AceName = "xn--bcher-kva.example";
    private const string Zone = "example.test";

    private static readonly IPAddress s_nameServer = IPAddress.Parse("192.0.2.53");
    private static readonly Asn1Tag s_dnsNameTag = new(TagClass.ContextSpecific, 2);

    private static AcmeServerHarness Harness()
    {
        AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));
        harness.DnsResolver.WithZone(Zone, "ns1.example.test", s_nameServer);

        return harness;
    }

    private static string BadCsr(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:badCSR","detail":"{{detail}}","status":400}""";

    private static string NotCertifiable(string name, string reason) =>
        BadCsr($"The CSR's subject alternative names include '{name}', which this ACME Server cannot certify: {reason}.");

    /// <summary>
    /// A CSR whose subject alternative names are dNSName entries holding exactly these strings:
    /// written here rather than by the platform's builder, which would put an IDN conversion of
    /// its own between the test and the bytes.
    /// </summary>
    private static byte[] WithDnsNamesAsWritten(ECDsa key, X500DistinguishedName subject, params string[] names)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            foreach (string name in names)
            {
                writer.WriteCharacterString(UniversalTagNumber.IA5String, name, s_dnsNameTag);
            }
        }

        CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509Extension("2.5.29.17", writer.Encode(), critical: false));

        return request.CreateSigningRequest();
    }

    private static async Task AssertRefusedAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        AcmeResponse order,
        byte[] csr,
        string expected)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        string before = await DatabaseState.OfAsync(harness, cancellationToken);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, cancellationToken);
        string after = await DatabaseState.OfAsync(harness, cancellationToken);
        AcmeResponse afterwards = await client.PostAsync(order.Location!, "", cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(expected, refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
        Assert.Equal(before, after);
        Assert.StartsWith("""{"status":"ready",""", afterwards.Body);
    }

    [Theory]
    [InlineData(new[] { "www.example.test." }, "www.example.test.", "DNS name 'www.example.test.' has a label that is empty or longer than 63 characters")]
    [InlineData(new[] { DnsName, "xn--a.example.test" }, "xn--a.example.test", "DNS name 'xn--a.example.test' has a label that begins with 'xn--' but is not valid Punycode (RFC 3492); send the A-label your IDN conversion produces")]
    [InlineData(new[] { DnsName, "www.*.example.test" }, "www.*.example.test", "DNS name 'www.*.example.test' contains a character other than letters, digits, hyphens and dots")]
    [InlineData(new[] { DnsName, "*" }, "*", "DNS name '*' contains a character other than letters, digits, hyphens and dots")]
    [InlineData(new[] { DnsName, "*.*.example.test" }, "*.*.example.test", "DNS name '*.*.example.test' contains a character other than letters, digits, hyphens and dots")]
    public async Task A_CSR_subject_alternative_name_that_cannot_be_an_Identifier_is_refused_and_nothing_is_submitted(
        string[] names,
        string refusedName,
        string reason)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        await AssertRefusedAsync(
            harness,
            client,
            order,
            WithDnsNamesAsWritten(key, new X500DistinguishedName(string.Empty), names),
            NotCertifiable(refusedName, reason));
    }

    [Fact]
    public async Task A_CSR_whose_common_name_carries_a_trailing_dot_is_refused_and_nothing_is_submitted()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        await AssertRefusedAsync(
            harness,
            client,
            order,
            WithDnsNamesAsWritten(key, new X500DistinguishedName("CN=www.example.test."), DnsName),
            BadCsr("The CSR's common name 'www.example.test.' is not among its subject alternative names. Every name must be a subject alternative name; the common name may repeat one of them or be left out."));
    }

    [Fact]
    public async Task A_CSR_whose_common_name_is_the_U_label_of_its_subject_alternative_name_is_refused_and_nothing_is_submitted()
    {
        // The common name is a UTF8String, so it can hold the Unicode form of the A-label the
        // Order names; only the A-label is an Identifier, and the common name must repeat one.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", AceName));
        X500DistinguishedNameBuilder subject = new();
        subject.AddCommonName("bücher.example");
        using ECDsa key = CertificateSigningRequests.NewKey();

        await AssertRefusedAsync(
            harness,
            client,
            order,
            WithDnsNamesAsWritten(key, subject.Build(), AceName),
            BadCsr("The CSR's common name 'bücher.example' is not among its subject alternative names. Every name must be a subject alternative name; the common name may repeat one of them or be left out."));
    }

    [Theory]
    [InlineData("*.example.test", "example.test")]
    [InlineData("example.test", "*.example.test")]
    public async Task A_CSR_with_a_wildcard_on_one_side_only_is_refused_and_nothing_is_submitted(string ordered, string requested)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness) { WildcardNameServer = s_nameServer };
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", ordered));
        using ECDsa key = CertificateSigningRequests.NewKey();

        await AssertRefusedAsync(
            harness,
            client,
            order,
            CertificateSigningRequests.WithoutSubject(key, requested),
            BadCsr($"The CSR names {requested}, which the Order is not for, and leaves out {ordered}, which the Order is for. The subject alternative names must be exactly the Order's identifiers."));
    }

    [Fact]
    public async Task A_CSR_naming_a_strict_subset_of_the_Order_is_refused_and_nothing_is_submitted()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(
            harness,
            TestContext.Current.CancellationToken,
            ("dns", DnsName),
            ("dns", "api.example.test"));
        using ECDsa key = CertificateSigningRequests.NewKey();

        await AssertRefusedAsync(
            harness,
            client,
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            BadCsr("The CSR leaves out api.example.test, which the Order is for. The subject alternative names must be exactly the Order's identifiers."));
    }

    [Fact]
    public async Task An_IPv6_Order_written_non_canonically_is_canonicalised_and_finalized_with_the_16_byte_address()
    {
        // RFC 4291 §2.2: case, zero runs and where '::' stands are spellings of one address, so
        // newOrder stores the canonical one, and a CSR carrying the address's 16 bytes names it.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"ip","value":"2001:DB8:0:0::1"}]}""",
            cancellationToken);
        AcmeResponse authorization = await client.PostAsync(RawJson.Strings(order.Body, "authorizations").Single(), "", cancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");
        harness.OutboundHttpProbe.Responses[new Uri("http://[2001:db8::1]/.well-known/acme-challenge/" + challenge.Token)] =
            new OutboundHttpResponse(200, client.KeyAuthorizationFor(challenge.Token));
        await client.PostAsync(challenge.Url, "{}", cancellationToken);
        await harness.RunBackgroundCycleAsync(cancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, "2001:db8::1");

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, cancellationToken);

        Assert.Equal(HttpStatusCode.Created, order.StatusCode);
        Assert.Contains("""
            "identifiers":[{"type":"ip","value":"2001:db8::1"}]
            """.Trim(), order.Body);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
        Assert.Equal(csr, Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateSigningRequestDer);
    }

    [Theory]
    [InlineData("www.example.test.", "DNS name 'www.example.test.' has a label that is empty or longer than 63 characters.")]
    [InlineData("bücher.example", "DNS name 'bücher.example' contains a character that is not ASCII; send internationalized names as A-labels (xn--...).")]
    [InlineData("www.*.example.test", "DNS name 'www.*.example.test' contains a character other than letters, digits, hyphens and dots.")]
    [InlineData("*", "DNS name '*' contains a character other than letters, digits, hyphens and dots.")]
    [InlineData("*.*.example.test", "DNS name '*.*.example.test' contains a character other than letters, digits, hyphens and dots.")]
    public async Task NewOrder_refuses_a_name_that_cannot_be_an_Identifier_and_places_no_Order(string value, string detail)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        string before = await DatabaseState.OfAsync(harness, cancellationToken);

        AcmeResponse response = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{value}}"}]}""",
            cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"{{detail}}","status":400}""",
            response.Body);
        Assert.Null(response.Location);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
    }
}
