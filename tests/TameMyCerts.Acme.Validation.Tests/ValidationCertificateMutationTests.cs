using System.Formats.Asn1;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Tests;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Seeded mutations of the Validation Certificate a host presents for <c>tls-alpn-01</c>: of its
/// bytes as sent, and of its TBSCertificate signed again by the client's key, which is what gets a
/// mutation into the subject alternative name and the acmeIdentifier extension. Nothing escapes the
/// validator, and it accepts only a certificate in which the platform reads exactly one dNSName or
/// iPAddress, the Identifier, and exactly one critical acmeIdentifier extension holding one DER
/// OCTET STRING of the Key Authorization's digest (RFC 8737 §3, RFC 8738 §6).
/// </summary>
public sealed class ValidationCertificateMutationTests
{
    private const string Token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    private const string KeyAuthorization = Token + ".nDNtTFB6VKzMzOSxRMlAe1Y5A7KCa0Cbqe8XAhcSGV0";
    private const string SubjectAlternativeNameOid = "2.5.29.17";

    // GeneralName CHOICE tags (RFC 5280 §4.2.1.6).
    private const int Rfc822Name = 1;
    private const int DnsName = 2;
    private const int UniformResourceIdentifier = 6;
    private const int IpAddress = 7;

    internal const string Tls = "urn:ietf:params:acme:error:tls";
    private const string Unauthorized = "urn:ietf:params:acme:error:unauthorized";

    private static readonly byte[] s_digest = SHA256.HashData(Encoding.ASCII.GetBytes(KeyAuthorization));

    [Theory]
    [InlineData(IdentifierType.Dns, "www.example.test", 111911)]
    [InlineData(IdentifierType.Ip, "192.0.2.10", 111921)]
    public async Task A_mutated_Validation_Certificate_throws_nothing_and_is_accepted_only_naming_exactly_the_Identifier_with_its_digest(
        IdentifierType type,
        string value,
        int seed)
    {
        Identifier identifier = new(type, value);
        using var key = RSA.Create(WeakRsaKeys.FermatResistantNeighbours());
        byte[] sample = Sample(identifier, key);
        byte[] tbs = ResignedCertificate.TbsOf(sample);
        MutationFindings findings = new();
        int accepted = 0;

        Assert.True((await ValidateAsync(identifier, sample)).Succeeded, "The unmutated Validation Certificate is not accepted.");

        IEnumerable<Mutation> resigned = Mutator.Bytes(tbs, seed + 2, 300)
            .Concat(Mutator.DerLengths(tbs, seed + 3, 200))
            .Concat(Mutator.Truncations(tbs, 8))
            .Concat(CertificateExtensionEdits.Structural(tbs))
            .Concat(CertificateExtensionEdits.Values(SubjectAlternativeNameOid, SubjectAlternativeNames(identifier)))
            .Concat(CertificateExtensionEdits.Values(ValidationCertificate.AcmeIdentifierOid, AcmeIdentifiers()))
            .Concat(CertificateExtensionEdits.Values(ValidationCertificate.AcmeIdentifierOid, [("the right digest", OctetString(s_digest))], critical: false));

        IEnumerable<Mutation> mutations = Mutator.Bytes(sample, seed, 300)
            .Concat(Mutator.Truncations(sample, 24))
            .Concat(Mutator.DerLengths(sample, seed + 1, 200))
            .Concat(resigned.Select(inner => ResignedCertificate.Of(inner, tbs, key)));

        foreach (Mutation mutation in mutations)
        {
            byte[] mutated = mutation.Apply(sample);

            await findings.CheckAsync(mutation, mutated, async () =>
            {
                (string? violation, bool succeeded) = await ValidateAndJudgeAsync(identifier, mutated);

                if (succeeded)
                {
                    accepted++;
                }

                return violation;
            });
        }

        findings.AssertNone(minimum: 1130);

        // Re-signed mutations outside the names and the digest, of the serial number or the
        // validity say, are still proofs: the run reached the checks of the contents.
        Assert.InRange(accepted, 20, findings.Checked);
    }

    /// <summary>
    /// Validates with the bytes as the presented certificate: what is wrong with the outcome, or
    /// null when nothing is, and whether it was a success.
    /// </summary>
    internal static async Task<(string? Violation, bool Succeeded)> ValidateAndJudgeAsync(Identifier identifier, byte[] mutated)
    {
        ChallengeValidationOutcome outcome = await ValidateAsync(identifier, mutated);

        if (!outcome.Succeeded)
        {
            return (outcome.Error!.Type is Tls or Unauthorized
                ? null
                : $"refused the certificate as {outcome.Error.Type}, which a certificate's contents cannot cause", false);
        }

        return (Judge(mutated, identifier), true);
    }

    /// <summary>
    /// What is wrong with having accepted the certificate, as the platform reads it, or null when
    /// it is a proof RFC 8737 §3 allows.
    /// </summary>
    private static string? Judge(byte[] mutated, Identifier identifier)
    {
        X509Certificate2 certificate;

        try
        {
            certificate = X509CertificateLoader.LoadCertificate(mutated);
        }
        catch (CryptographicException)
        {
            return "accepted a certificate the platform cannot load";
        }

        using (certificate)
        {
            if (!certificate.RawData.AsSpan().SequenceEqual(mutated))
            {
                return "accepted bytes that are not exactly the certificate the platform reads in them";
            }

            List<X509Extension> extensions = [.. certificate.Extensions];

            if (extensions.GroupBy(extension => extension.Oid?.Value).Any(group => group.Count() > 1))
            {
                return "accepted a certificate that carries an extension more than once";
            }

            List<string> names = [];

            foreach (X509SubjectAlternativeNameExtension extension in extensions.OfType<X509SubjectAlternativeNameExtension>())
            {
                try
                {
                    names.AddRange(extension.EnumerateDnsNames().Select(name => "dns:" + name.ToLowerInvariant()));
                    names.AddRange(extension.EnumerateIPAddresses().Select(address => "ip:" + address));
                }
                catch (CryptographicException)
                {
                    return "accepted a subject alternative name the platform cannot decode";
                }
            }

            string expected = identifier.Type is IdentifierType.Dns
                ? "dns:" + identifier.Value.ToLowerInvariant()
                : "ip:" + IPAddress.Parse(identifier.Value);

            if (names.Count is not 1 || names[0] != expected)
            {
                return $"accepted a certificate in which the platform reads the names {string.Join(", ", names)}, not exactly {expected}";
            }

            X509Extension? acmeIdentifier = extensions.SingleOrDefault(extension => extension.Oid?.Value is ValidationCertificate.AcmeIdentifierOid);

            if (acmeIdentifier is null || !acmeIdentifier.Critical)
            {
                return "accepted a certificate without a critical acmeIdentifier extension";
            }

            try
            {
                AsnReader reader = new(acmeIdentifier.RawData, AsnEncodingRules.DER);
                byte[] digest = reader.ReadOctetString();
                reader.ThrowIfNotEmpty();

                return digest.AsSpan().SequenceEqual(s_digest) ? null : "accepted an acmeIdentifier extension holding another digest";
            }
            catch (AsnContentException)
            {
                return "accepted an acmeIdentifier extension that is not one DER OCTET STRING";
            }
        }
    }

    internal static Task<ChallengeValidationOutcome> ValidateAsync(Identifier identifier, byte[] certificate) =>
        new TlsAlpn01ChallengeValidator(new CertificateProbe(certificate), new StubAddressResolver(), ValidationTargets.Policy(), TimeProvider.System)
            .ValidateAsync(new ChallengeValidationRequest(identifier, Token, KeyAuthorization), TestContext.Current.CancellationToken);

    /// <summary>
    /// The Validation Certificate a well-behaved client presents, the same on every run: fixed key,
    /// serial number and validity, and a PKCS#1 v1.5 signature.
    /// </summary>
    private static byte[] Sample(Identifier identifier, RSA key)
    {
        CertificateRequest request = new("CN=acme-tls-01 validation", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        SubjectAlternativeNameBuilder names = new();

        if (identifier.Type is IdentifierType.Dns)
        {
            names.AddDnsName(identifier.Value);
        }
        else
        {
            names.AddIpAddress(IPAddress.Parse(identifier.Value));
        }

        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509Extension(ValidationCertificate.AcmeIdentifierOid, OctetString(s_digest), critical: true));

        using X509Certificate2 certificate = request.Create(
            request.SubjectName,
            X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pkcs1),
            new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero),
            new DateTimeOffset(2026, 1, 8, 0, 0, 0, TimeSpan.Zero),
            [0x11, 0x19, 0x02]);

        return certificate.RawData;
    }

    /// <summary>Subject alternative names that are near misses of the one a Validation Certificate must carry, and two that are not misses.</summary>
    private static IEnumerable<(string Kind, byte[] Value)> SubjectAlternativeNames(Identifier identifier)
    {
        byte[] dns = Encoding.ASCII.GetBytes(identifier.Type is IdentifierType.Dns ? identifier.Value : "www.example.test");
        byte[] address = identifier.Type is IdentifierType.Ip ? IPAddress.Parse(identifier.Value).GetAddressBytes() : [192, 0, 2, 10];
        byte[] other = Encoding.ASCII.GetBytes("other.example.test");
        byte[] mail = Encoding.ASCII.GetBytes("admin@example.test");
        byte[] own = identifier.Type is IdentifierType.Dns ? dns : address;
        int tag = identifier.Type is IdentifierType.Dns ? DnsName : IpAddress;

        return
        [
            ("the Identifier alone", GeneralNames((tag, own))),
            ("the Identifier in upper case", GeneralNames((DnsName, Encoding.ASCII.GetBytes(Encoding.ASCII.GetString(dns).ToUpperInvariant())))),
            ("no name", GeneralNames()),
            ("the Identifier twice", GeneralNames((tag, own), (tag, own))),
            ("the Identifier and another name", GeneralNames((tag, own), (DnsName, other))),
            ("another name and the Identifier", GeneralNames((DnsName, other), (tag, own))),
            ("an e-mail address and the Identifier", GeneralNames((Rfc822Name, mail), (tag, own))),
            ("the name with a trailing dot", GeneralNames((DnsName, [.. dns, (byte)'.']))),
            ("the name with a NUL and another name after it", GeneralNames((DnsName, [.. dns, 0x00, .. other]))),
            ("the name's parent as a wildcard", GeneralNames((DnsName, "*."u8.ToArray().Concat(dns.SkipWhile(octet => octet != '.').Skip(1)).ToArray()))),
            ("the address as a dNSName", GeneralNames((DnsName, Encoding.ASCII.GetBytes(new IPAddress(address).ToString())))),
            ("the name as an iPAddress", GeneralNames((IpAddress, dns))),
            ("the address in five octets", GeneralNames((IpAddress, [.. address, 0x00]))),
            ("the address IPv4-mapped in sixteen octets", GeneralNames((IpAddress, new IPAddress(address).MapToIPv6().GetAddressBytes()))),
            ("the Identifier as a URI", GeneralNames((UniformResourceIdentifier, dns))),
            ("the GeneralNames of the Identifier wrapped in an OCTET STRING", OctetString(GeneralNames((tag, own)))),
        ];
    }

    /// <summary>acmeIdentifier values that are near misses of the one RFC 8737 §3 defines.</summary>
    private static IEnumerable<(string Kind, byte[] Value)> AcmeIdentifiers()
    {
        AsnWriter sequence = new(AsnEncodingRules.DER);

        using (sequence.PushSequence())
        {
            sequence.WriteOctetString(s_digest);
        }

        return
        [
            ("the right digest", OctetString(s_digest)),
            ("the digest cut to 31 octets", OctetString(s_digest[..31])),
            ("the digest and one octet more", OctetString([.. s_digest, 0x00])),
            ("the digest of something else", OctetString(SHA256.HashData("something else"u8))),
            ("the digest bare", s_digest),
            ("the digest in a SEQUENCE", sequence.Encode()),
            ("the digest twice", [.. OctetString(s_digest), .. OctetString(s_digest)]),
            ("the digest in a constructed OCTET STRING", [0x24, 0x22, .. OctetString(s_digest)]),
            ("the digest as a UTF8String", [0x0C, 0x20, .. s_digest]),
            ("an empty OCTET STRING", OctetString([])),
            ("the digest's OCTET STRING wrapped once more", OctetString(OctetString(s_digest))),
        ];
    }

    /// <summary>GeneralNames of exactly these entries, each a primitive context-specific value of the given tag.</summary>
    private static byte[] GeneralNames(params (int Tag, byte[] Value)[] names)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            foreach ((int tag, byte[] value) in names)
            {
                writer.WriteOctetString(value, new Asn1Tag(TagClass.ContextSpecific, tag));
            }
        }

        return writer.Encode();
    }

    private static byte[] OctetString(byte[] value)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.WriteOctetString(value);

        return writer.Encode();
    }

    /// <summary>A handshake that negotiated acme-tls/1 over TLS 1.3 and yielded exactly these bytes as the certificate.</summary>
    private sealed class CertificateProbe(byte[] certificate) : ITlsAlpnProbe
    {
        public Task<TlsAlpnHandshake> HandshakeAsync(TlsAlpnTarget target, CancellationToken cancellationToken) =>
            Task.FromResult(new TlsAlpnHandshake(TlsAlpnPolicy.ApplicationProtocol, SslProtocols.Tls13, certificate));
    }
}
