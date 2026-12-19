using System.Formats.Asn1;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// The largest request bodies the protocol can produce within the ACME Server's own limits, a
/// hundred Identifiers per Order of a DNS name of at most 253 characters each, built with real
/// keys and measured against the <c>maxAllowedContentLength</c> of the shipped <c>web.config</c>.
/// The certificate a revocation carries is issued the way an AD CS Certification Authority issues
/// one, with its revocation, issuer and template extensions, and signed with a key of the same
/// kind as the certificate's. URLs, nonce and <c>kid</c> are the in-memory host's real ones; a
/// deployment's longer base URL adds a few dozen bytes. Each size is written to the test output.
/// </summary>
public sealed class RequestSizeLimitTests
{
    private const string NoPostQuantum = "This host's CNG has no post-quantum support.";

    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    private const string CertificationAuthorityName = "CN=CONTOSO-ISSUING-CA, DC=contoso, DC=com";

    public enum Request
    {
        /// <summary>revokeCert signed with the certificate's own key, embedded in <c>jwk</c>, for a certificate naming the most Identifiers.</summary>
        RevokeCertWithCertificateKey,

        /// <summary>finalize by <c>kid</c>, with a CSR naming the most Identifiers.</summary>
        Finalize,

        /// <summary>finalize by <c>kid</c>, with a CSR that also puts the first name in its common name, as simple-acme does.</summary>
        FinalizeWithCommonName,

        /// <summary>newOrder by <c>kid</c>, naming the most Identifiers.</summary>
        NewOrder,

        /// <summary>keyChange from a key of the kind to another, the inner JWS embedding the new key and naming the old one.</summary>
        KeyChange,

        /// <summary>newAccount, the key embedded in <c>jwk</c>.</summary>
        NewAccount,

        /// <summary>A POST-as-GET of the Order by <c>kid</c>.</summary>
        PostAsGet,
    }

    public enum Keys
    {
        /// <summary>ML-DSA-87: the Account key, the certificate's key and the Certification Authority's.</summary>
        MlDsa87,

        /// <summary>RSA 4096 bits with SHA-256, for comparison.</summary>
        Rsa4096,

        /// <summary>ECDSA on P-521 with SHA-512, for comparison.</summary>
        EcP521,
    }

    public static TheoryData<Request, Keys> Cases()
    {
        TheoryData<Request, Keys> cases = [];

        foreach (Request request in Enum.GetValues<Request>())
        {
            foreach (Keys keys in Enum.GetValues<Keys>())
            {
                cases.Add(request, keys);
            }
        }

        return cases;
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task The_largest_request_body_the_protocol_produces_fits_the_web_config_limit(Request request, Keys keys)
    {
        Assert.SkipWhen(keys is Keys.MlDsa87 && !MLDsa.IsSupported, NoPostQuantum);
        long limit = MaxAllowedContentLength();

        int size = await LargestBodyAsync(request, keys, TestContext.Current.CancellationToken);
        TestContext.Current.TestOutputHelper?.WriteLine(
            string.Create(CultureInfo.InvariantCulture, $"{request} with {keys}: {size} bytes; the limit is {limit}."));

        Assert.True(size <= limit, $"{request} with {keys} is {size} bytes, over the maxAllowedContentLength of {limit} in web.config.");
    }

    [Fact]
    public void The_longest_names_are_a_hundred_valid_DNS_names_of_253_characters()
    {
        string[] names = LongestNames();

        Assert.Equal(Order.MaximumIdentifiers, names.Distinct(StringComparer.Ordinal).Count());
        Assert.All(names, name => Assert.Equal(253, name.Length));
        Assert.All(names, name => Assert.True(Identifier.Parse("dns", name).IsValid, name));
    }

    /// <summary>The body of the request, as the client sends it, in bytes.</summary>
    private static async Task<int> LargestBodyAsync(Request request, Keys keys, CancellationToken cancellationToken)
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness, Signing(NewKey(keys)));
        string[] names = LongestNames();

        if (request is Request.NewAccount)
        {
            return await BodySizeAsync(client, AcmeTestClient.NewAccountUrl, """{"termsOfServiceAgreed":true}""", cancellationToken);
        }

        if (request is Request.RevokeCertWithCertificateKey)
        {
            object certificateKey = NewKey(keys);
            using X509Certificate2 certificate = IssueCertificate(certificateKey, NewKey(keys), names);
            using AcmeTestClient holder = new(harness, Signing(certificateKey));

            return await BodySizeAsync(
                holder,
                RevokeCertUrl,
                $$"""{"certificate":"{{System.Buffers.Text.Base64Url.EncodeToString(certificate.RawData)}}","reason":1}""",
                cancellationToken);
        }

        AcmeResponse registered = await client.RegisterAsync(cancellationToken);
        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
        string orderPayload = AcmeTestClient.OrderPayload(null, null, [.. names.Select(name => ("dns", name))]);

        if (request is Request.NewOrder)
        {
            return await BodySizeAsync(client, AcmeTestClient.NewOrderUrl, orderPayload, cancellationToken);
        }

        if (request is Request.KeyChange)
        {
            using AcmeSigningKey newKey = Signing(NewKey(keys));
            JwsRequestBuilder inner = new(newKey)
            {
                Url = AcmeTestClient.KeyChangeUrl,
                JwkJson = newKey.Jwk,
                Payload = $$"""{"account":"{{client.AccountUrl}}","oldKey":{{client.Key.Jwk}}}""",
            };

            return await BodySizeAsync(client, AcmeTestClient.KeyChangeUrl, inner.BuildJson(), cancellationToken);
        }

        // The real Order, so that its URLs are the ones a client would sign.
        AcmeResponse order = await client.NewOrderAsync(orderPayload, cancellationToken);
        Assert.Equal(HttpStatusCode.Created, order.StatusCode);

        if (request is Request.PostAsGet)
        {
            return await BodySizeAsync(client, order.Location!, "", cancellationToken);
        }

        object csrKey = NewKey(keys);
        using AcmeSigningKey ownsCsrKey = Signing(csrKey);

        return await BodySizeAsync(
            client,
            Endpoints.RawJson.Text(order.Body, "finalize"),
            CertificateSigningRequests.Payload(SigningRequest(
                csrKey,
                new X500DistinguishedName(request is Request.FinalizeWithCommonName ? "CN=" + names[0] : string.Empty),
                names)),
            cancellationToken);
    }

    /// <summary>The flattened JWS the client would POST, signed as it signs, in UTF-8 bytes.</summary>
    private static async Task<int> BodySizeAsync(AcmeTestClient client, string url, string payload, CancellationToken cancellationToken)
    {
        JwsRequestBuilder builder = new(client.Key)
        {
            Url = url,
            Payload = payload,
            Nonce = await client.NewNonceAsync(cancellationToken),
        };

        if (client.AccountUrl is null)
        {
            builder.JwkJson = client.Key.Jwk;
        }
        else
        {
            builder.Kid = client.AccountUrl;
        }

        return Encoding.UTF8.GetByteCount(builder.BuildJson());
    }

    private static long MaxAllowedContentLength()
    {
        var webConfig = XDocument.Load(Path.Combine(AcmeServerHarness.ServerContentRoot, "web.config"));

        return long.Parse(
            webConfig.Descendants("requestLimits").Single().Attribute("maxAllowedContentLength")!.Value,
            CultureInfo.InvariantCulture);
    }

    /// <summary>A hundred distinct DNS names of 253 characters, the longest the ACME Server accepts, in labels of at most 63.</summary>
    private static string[] LongestNames() =>
        [.. Enumerable.Range(0, Order.MaximumIdentifiers).Select(index =>
            string.Create(CultureInfo.InvariantCulture, $"n{index:D2}") + new string('a', 60) + "." + new string('b', 63) + "."
            + new string('c', 63) + "." + new string('d', 56) + ".test")];

    private static object NewKey(Keys keys) => keys switch
    {
        Keys.MlDsa87 => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87),
        Keys.Rsa4096 => RSA.Create(4096),
        _ => ECDsa.Create(ECCurve.NamedCurves.nistP521),
    };

    /// <summary>The key as a client signs with it; disposing it disposes the key.</summary>
    private static AcmeSigningKey Signing(object key) => key switch
    {
        MLDsa mlDsa => AcmeSigningKey.FromMlDsa(mlDsa),
        RSA rsa => AcmeSigningKey.FromRsa(rsa),
        _ => AcmeSigningKey.FromEcdsa((ECDsa)key),
    };

    private static CertificateRequest RequestFor(object key, X500DistinguishedName subject) => key switch
    {
        // The platform marks writing a request with an ML-DSA key as for evaluation; the test only
        // needs its bytes.
#pragma warning disable SYSLIB5006
        MLDsa mlDsa => new CertificateRequest(subject, mlDsa),
#pragma warning restore SYSLIB5006
        RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        _ => new CertificateRequest(subject, (ECDsa)key, HashAlgorithmName.SHA512),
    };

    /// <summary>A CSR naming the names in its subject alternative names, the way a client sends one.</summary>
    private static byte[] SigningRequest(object key, X500DistinguishedName subject, string[] names)
    {
        CertificateRequest request = RequestFor(key, subject);
        request.CertificateExtensions.Add(AlternativeNames(names));

        return request.CreateSigningRequest();
    }

    /// <summary>
    /// The certificate an AD CS Certification Authority signing with <paramref name="authorityKey"/>
    /// issues for the names: their subject alternative names, key usage, extended key usage and
    /// application policies, key identifiers, the default LDAP and HTTP revocation and issuer
    /// locations, the template extension, and a serial number of 19 octets.
    /// </summary>
    private static X509Certificate2 IssueCertificate(object certificateKey, object authorityKey, string[] names)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        CertificateRequest authorityRequest = RequestFor(authorityKey, new X500DistinguishedName(CertificationAuthorityName));
        authorityRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        authorityRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(authorityRequest.PublicKey, false));
        using X509Certificate2 authority = authorityRequest.CreateSelfSigned(now.AddDays(-1), now.AddYears(10));
        using var ownsAuthorityKey = (IDisposable)authorityKey;

        CertificateRequest request = RequestFor(certificateKey, new X500DistinguishedName(string.Empty));
        request.CertificateExtensions.Add(AlternativeNames(names));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(authority, true, false));
        request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(
        [
            "ldap:///CN=CONTOSO-ISSUING-CA,CN=CA01,CN=CDP,CN=Public%20Key%20Services,CN=Services,CN=Configuration,DC=contoso,DC=com?certificateRevocationList?base?objectClass=cRLDistributionPoint",
            "http://pki.contoso.com/CertEnroll/CONTOSO-ISSUING-CA.crl",
        ]));
        request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
            ["http://ocsp.contoso.com/ocsp"],
            [
                "ldap:///CN=CONTOSO-ISSUING-CA,CN=AIA,CN=Public%20Key%20Services,CN=Services,CN=Configuration,DC=contoso,DC=com?cACertificate?base?objectClass=certificationAuthority",
                "http://pki.contoso.com/CertEnroll/CA01.contoso.com_CONTOSO-ISSUING-CA.crt",
            ]));
        request.CertificateExtensions.Add(TemplateExtension());
        request.CertificateExtensions.Add(ApplicationPoliciesExtension());

        byte[] serialNumber = RandomNumberGenerator.GetBytes(19);
        serialNumber[0] = (byte)((serialNumber[0] & 0x7F) | 0x10);

        // The platform issues from an ML-DSA certificate only through a signature generator, so
        // every kind is issued that way.
        return request.Create(authority.SubjectName, SignatureGenerator(authorityKey), now.AddHours(-1), now.AddYears(1), serialNumber);
    }

    private static X509SignatureGenerator SignatureGenerator(object key) => key switch
    {
#pragma warning disable SYSLIB5006
        MLDsa mlDsa => X509SignatureGenerator.CreateForMLDsa(mlDsa),
#pragma warning restore SYSLIB5006
        RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
        _ => X509SignatureGenerator.CreateForECDsa((ECDsa)key),
    };

    private static X509Extension AlternativeNames(string[] names)
    {
        SubjectAlternativeNameBuilder alternativeNames = new();

        foreach (string name in names)
        {
            alternativeNames.AddDnsName(name);
        }

        return alternativeNames.Build();
    }

    /// <summary>The certificate template information extension (szOID_CERTIFICATE_TEMPLATE) with an object identifier of the length AD CS assigns.</summary>
    private static X509Extension TemplateExtension()
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.3.6.1.4.1.311.21.8.8211837.1474565.4513025.1588624.9213425.168.13385744.12459263");
            writer.WriteInteger(100);
            writer.WriteInteger(4);
        }

        return new X509Extension("1.3.6.1.4.1.311.21.7", writer.Encode(), false);
    }

    /// <summary>The application policies extension (szOID_APPLICATION_CERT_POLICIES) naming server authentication.</summary>
    private static X509Extension ApplicationPoliciesExtension()
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.3.6.1.5.5.7.3.1");
            }
        }

        return new X509Extension("1.3.6.1.4.1.311.21.10", writer.Encode(), false);
    }
}
