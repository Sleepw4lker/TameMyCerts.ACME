using System.Diagnostics;
using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Values far longer than any client sends, yet inside the 128 KiB a request body may have at the
/// wire (ADR 0056), which the in-memory host does not enforce: a 'kid' of ten thousand characters,
/// a DNS Identifier one character over the 253 a name may have, and a CSR that fills the body with
/// thousands of subject alternative names or one large unknown extension. Each is answered with
/// the problem its content earns, echoes a bounded part of what was sent, and is never a 500.
/// </summary>
/// <remarks>
/// The two CSRs that fill the body also guard against work that grows faster than linearly in the
/// input: a parser or a name comparison quadratic in what the client sent, which a value this size
/// makes many times slower. That is checked as a ratio, the CSR near the wire limit against one a
/// quarter its size, not against a fixed time: a busy runner slows both sizes alike, while
/// quadratic work makes the larger one take about 16 times as long on any machine (#1857).
/// </remarks>
public sealed class OversizedValueTests
{
    private const string DnsName = "www.example.test";

    /// <summary>The largest request body the wire lets through (ADR 0056).</summary>
    private const int WireLimit = 131_072;

    /// <summary>How many times each size of CSR is finalized; the fastest of them is the one compared.</summary>
    private const int Rounds = 3;

    /// <summary>
    /// How many times as long the CSR near the wire limit may take as one a quarter its size. Work
    /// linear in the input takes at most 4 times as long, less with the fixed cost of a request on
    /// top of it; work quadratic in the input takes 16 times as long.
    /// </summary>
    private const int MaximumRatio = 8;

    /// <summary>Short names, so that as many as possible fit: 4,700 of them fill the body nearly to the wire limit.</summary>
    private static readonly string[] s_namesNotOnTheOrder = [.. Enumerable.Range(0, 4_700).Select(index => $"n{index:D4}.example")];

    /// <summary>What a CSR naming the Order's name and all of <see cref="s_namesNotOnTheOrder"/> is answered with.</summary>
    private static readonly string s_boundedRefusal = BoundedRefusal(s_namesNotOnTheOrder.Length);

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_kid_of_ten_thousand_characters_is_accountDoesNotExist_echoing_64_of_them(bool startsWithARealAccount)
    {
        // The account identifier is a varchar(32) column: on SQL Server the lookup must neither
        // fail on the longer parameter nor cut it to the column's size, which would find the
        // Account whose identifier the tail begins with.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient registered = new(harness);
        await registered.RegisterAsync(cancellationToken);
        using AcmeTestClient client = new(harness);
        string prefix = startsWithARealAccount ? registered.AccountId : string.Empty;
        string kid = AcmeServerHarness.BaseUrl + "/acme/account/" + prefix + new string('A', 10_000 - prefix.Length);
        client.AccountUrl = kid;

        AcmeResponse response = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, null, [("dns", DnsName)]),
            cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"No Account exists at '{{kid[..64]}}...'.","status":400}""",
            response.Body);
    }

    [Fact]
    public async Task A_DNS_name_of_254_characters_at_newOrder_is_rejectedIdentifier_echoing_its_start_and_places_no_Order()
    {
        // RFC 1035 §2.3.4 and RFC 8555 §7.4: a name over 253 characters cannot be certified.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        string label = new('a', 63);
        string name = string.Join('.', label, label, label, new string('a', 62));
        Assert.Equal(254, name.Length);
        string before = await DatabaseState.OfAsync(harness, cancellationToken);

        AcmeResponse response = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, null, [("dns", name)]),
            cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"DNS name '{{name[..64]}}...' is longer than 253 characters.","status":400}""",
            response.Body);
        Assert.Null(response.Location);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
    }

    [Fact]
    public async Task A_CSR_filling_the_body_with_thousands_of_names_not_on_the_Order_is_badCSR_in_linear_time_before_the_Certification_Authority()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();
        string[] aQuarterOfTheNames = s_namesNotOnTheOrder[..(s_namesNotOnTheOrder.Length / 4)];
        byte[] fillingTheBody = CertificateSigningRequests.WithoutSubject(key, [DnsName, .. s_namesNotOnTheOrder]);
        byte[] aQuarterOfIt = CertificateSigningRequests.WithoutSubject(key, [DnsName, .. aQuarterOfTheNames]);

        await AssertScalesLinearlyAsync(async nearTheLimit =>
        {
            AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
            string before = await DatabaseState.OfAsync(harness, cancellationToken);

            byte[] csr = nearTheLimit ? fillingTheBody : aQuarterOfIt;

            (AcmeResponse refused, TimeSpan elapsed) = await FinalizeTimedAsync(client, order, csr, nearTheLimit, cancellationToken);

            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            Assert.Equal(nearTheLimit ? s_boundedRefusal : BoundedRefusal(aQuarterOfTheNames.Length), refused.Body);
            Assert.Empty(harness.CertificationAuthorityClient.Submissions);
            Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));

            return elapsed;
        });
    }

    [Fact]
    public async Task A_CSR_with_thousands_of_names_not_on_the_Order_is_answered_with_a_bounded_echo_of_them()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, [DnsName, .. s_namesNotOnTheOrder]);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, cancellationToken);

        // Five of the names and the count of the rest (#1149); every name is in the Diagnostic Log.
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(s_boundedRefusal, refused.Body);
        Assert.True(refused.Body.Length < 1_024, $"The problem document is {refused.Body.Length} characters.");
        Assert.Contains(
            harness.Log.Entries,
            entry => entry.Message.Contains(s_namesNotOnTheOrder[^1], StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_CSR_filling_the_body_with_one_unknown_extension_is_forwarded_untouched_in_linear_time()
    {
        // An extension the ACME Server has no rule for is the Certification Authority's to judge
        // (ADR 0001): its size changes nothing.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();
        int finalizations = 0;

        await AssertScalesLinearlyAsync(async nearTheLimit =>
        {
            // A name of its own each time: the same name issued over and over would meet the
            // duplicate certificate limit.
            string name = $"www{++finalizations}.example.test";
            AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", name));
            byte[] csr = WithUnknownExtension(key, name, nearTheLimit ? 70_000 : 70_000 / 4);
            int submitted = harness.CertificationAuthorityClient.Submissions.Count;

            (AcmeResponse finalized, TimeSpan elapsed) = await FinalizeTimedAsync(client, order, csr, nearTheLimit, cancellationToken);

            Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
            Assert.StartsWith("""{"status":"valid",""", finalized.Body);
            Assert.Equal(csr, Assert.Single(harness.CertificationAuthorityClient.Submissions.Skip(submitted)).CertificateSigningRequestDer);

            return elapsed;
        });

        static byte[] WithUnknownExtension(ECDsa key, string name, int length)
        {
            AsnWriter value = new(AsnEncodingRules.DER);
            value.WriteOctetString(new byte[length]);

            return CertificateSigningRequests.Customised(
                key,
                request => request.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.99999.1", value.Encode(), false)),
                name);
        }
    }

    /// <summary>
    /// What a CSR naming the Order's name and the first <paramref name="count"/> of
    /// <see cref="s_namesNotOnTheOrder"/> is answered with: five of them and the count of the rest.
    /// </summary>
    private static string BoundedRefusal(int count) =>
        """{"type":"urn:ietf:params:acme:error:badCSR","detail":"The CSR names n0000.example, n0001.example, n0002.example, """ +
        $$"""n0003.example, n0004.example and {{count - 5}} more, which the Order is not for. """ +
        """The subject alternative names must be exactly the Order's identifiers.","status":400}""";

    /// <summary>
    /// Finalizes the CSR near the wire limit and one a quarter its size, <see cref="Rounds"/> times
    /// each in turn, and checks that the fastest finalization of the first took at most
    /// <see cref="MaximumRatio"/> times as long as the fastest of the second: the fastest of each
    /// leaves out the spikes of a busy machine, and its steady load slows both sizes alike.
    /// </summary>
    /// <param name="finalize">
    /// Finalizes the CSR near the wire limit (true) or the one a quarter its size (false) on a ready
    /// Order of its own, checks the answer, and returns how long finalizing took.
    /// </param>
    private static async Task AssertScalesLinearlyAsync(Func<bool, Task<TimeSpan>> finalize)
    {
        TimeSpan fastestNearTheLimit = TimeSpan.MaxValue;
        TimeSpan fastestQuarter = TimeSpan.MaxValue;

        for (int round = 0; round < Rounds; round++)
        {
            // The smaller first: the first finalization of all pays for compiling the code path,
            // which would otherwise count against the larger.
            TimeSpan elapsed = await finalize(false);
            fastestQuarter = elapsed < fastestQuarter ? elapsed : fastestQuarter;
            elapsed = await finalize(true);
            fastestNearTheLimit = elapsed < fastestNearTheLimit ? elapsed : fastestNearTheLimit;
        }

        Assert.True(
            fastestNearTheLimit <= fastestQuarter * MaximumRatio,
            $"Finalizing the CSR near the wire limit took {fastestNearTheLimit.TotalMilliseconds:F1} ms, more than " +
            $"{MaximumRatio} times the {fastestQuarter.TotalMilliseconds:F1} ms that one a quarter its size took.");
    }

    /// <summary>
    /// Finalizes and times it; <paramref name="nearTheWireLimit"/> also checks that the request
    /// body is near the wire limit and inside it: the CSR is encoded twice in base64url on its way
    /// into the body, so a CSR of about 70 KB fills the 128 KiB.
    /// </summary>
    private static async Task<(AcmeResponse Response, TimeSpan Elapsed)> FinalizeTimedAsync(
        AcmeTestClient client,
        AcmeResponse order,
        byte[] csr,
        bool nearTheWireLimit,
        CancellationToken cancellationToken)
    {
        int bodyLength = 0;
        var stopwatch = Stopwatch.StartNew();
        AcmeResponse response = await client.PostAsync(
            RawJson.Text(order.Body, "finalize"),
            CertificateSigningRequests.Payload(csr),
            cancellationToken,
            request => bodyLength = Encoding.UTF8.GetByteCount(request.BuildJson()));
        stopwatch.Stop();

        if (nearTheWireLimit)
        {
            Assert.InRange(bodyLength, WireLimit - 6_000, WireLimit);
        }

        return (response, stopwatch.Elapsed);
    }
}
