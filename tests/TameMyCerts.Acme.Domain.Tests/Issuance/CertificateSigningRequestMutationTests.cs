using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Domain.Tests.Fakes;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// Seeded mutations of a PKCS#10 CSR, both of the bytes as sent and of the CertificationRequestInfo
/// re-signed by the key, which is what gets a mutation past the signature and into the reading of
/// names. Reading never throws, and a CSR it accepts is one the platform loads with its signature
/// verified, for the same key of the same shape, exactly the names and extended key usages the
/// platform reads in it, a subject whose common name is one of those names, and nothing that
/// would instruct the Certification Authority, and no request attribute outside the allowlist
/// (RFC 8555 §7.4, RFC 2986, ADR 0087). A refusal is never a finding, so a mutation that leaves the
/// CSR with an RSA modulus anyone can factor, which is refused for it, agrees with the oracle.
/// </summary>
/// <remarks>
/// One sample per row: RSA, ECDSA and ML-DSA keys, the request attributes and extensions a Windows
/// client adds, each of three attributes and extensions that would instruct the CA alone, so that a
/// single mutation can make it unrecognisable, the renewal certificate attribute, which is outside
/// the allowlist, a subject of several components, and one whose component has several attributes.
/// </remarks>
public sealed class CertificateSigningRequestMutationTests
{
    private const string ExtensionRequestOid = "1.2.840.113549.1.9.14";

    /// <summary>
    /// The request attributes an accepted CSR may carry (ADR 0087): the extension request, which every
    /// measured ACME client sends, and the three the Windows enrollment API adds.
    /// </summary>
    private static readonly HashSet<string> s_acceptedAttributes =
    [
        ExtensionRequestOid,
        "1.3.6.1.4.1.311.21.20",
        "1.3.6.1.4.1.311.13.2.2",
        "1.3.6.1.4.1.311.13.2.3",
    ];

    /// <summary>
    /// What would instruct the Certification Authority: the name-value pair and
    /// szOID_CERT_EXTENSIONS attributes, the two template extensions and the security identifier
    /// extension. Checked in every accepted CSR, whatever its sample.
    /// </summary>
    private static readonly HashSet<string> s_instructions =
    [
        "1.3.6.1.4.1.311.13.2.1",
        "1.3.6.1.4.1.311.2.1.14",
        "1.3.6.1.4.1.311.21.7",
        "1.3.6.1.4.1.311.20.2",
        "1.3.6.1.4.1.311.25.2",
    ];

    /// <summary>
    /// Each sample, its seed, and the fewest mutations of it that must be accepted, about half of
    /// the fewest measured over several seeds; a sample that instructs the CA is refused as it
    /// stands, so few or none of its mutations are accepted. The ML-DSA row skips where CNG has no
    /// post-quantum support.
    /// </summary>
    public static TheoryData<string, int, int> Samples => new()
    {
        { "RSA key, common name, two DNS names, an IP address and EKUs", 9115, 10 },
        { "ECDSA P-256 key", 112001, 4 },
        { "ECDSA P-384 key", 112011, 5 },
        { "ML-DSA-65 key", 112021, 1 },
        { "Windows client request attributes and extensions", 112031, 20 },
        { "renewal certificate request attribute", 112091, 0 },
        { "name-value pair request attribute", 112041, 0 },
        { "szOID_CERT_EXTENSIONS request attribute", 112071, 0 },
        { "certificate template name extension", 112081, 0 },
        { "subject of several components", 112051, 10 },
        { "subject component of several attributes", 112061, 0 },
    };

    [Theory]
    [MemberData(nameof(Samples))]
    public void A_mutated_CSR_throws_nothing_and_is_accepted_only_for_the_key_and_names_it_really_carries(string kind, int seed, int acceptedFloor)
    {
        using var request = SampleRequest.Create(kind);
        byte[] sample = request.Bytes;
        byte[] info = ResignedSigningRequest.InfoOf(sample);
        FakeKeyAlgorithmSupport support = HostSupport();
        MutationFindings findings = new();
        int accepted = 0;

        IEnumerable<Mutation> mutations = Mutator.Bytes(sample, seed, 250)
            .Concat(Mutator.Truncations(sample, 40))
            .Concat(Mutator.DerLengths(sample, seed + 1, 150))
            .Concat(Mutator.Bytes(info, seed + 2, 250).Select(inner => request.Resign(inner, info)))
            .Concat(Mutator.DerLengths(info, seed + 3, 200).Select(inner => request.Resign(inner, info)))
            .Concat(Mutator.Truncations(info, 16).Select(inner => request.Resign(inner, info)));

        foreach (Mutation mutation in mutations)
        {
            byte[] mutated = mutation.Apply(sample);

            findings.Check(mutation, mutated, () =>
            {
                CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(mutated, support);
                accepted += result.IsValid ? 1 : 0;

                return Judge(mutated, result);
            });
        }

        findings.AssertNone(minimum: 880);

        // Accepted mutations are the ones the oracles below judge: a reader that refused them all
        // would leave every oracle unrun.
        Assert.InRange(accepted, acceptedFloor, findings.Checked);
    }

    /// <summary>What this host can verify, as the ACME Server would find it: ML-DSA only with post-quantum CNG.</summary>
    private static FakeKeyAlgorithmSupport HostSupport()
    {
        FakeKeyAlgorithmSupport support = new();

        if (!MLDsa.IsSupported)
        {
            support.Unverifiable.UnionWith([KeyAlgorithm.MlDsa44, KeyAlgorithm.MlDsa65, KeyAlgorithm.MlDsa87]);
        }

        return support;
    }

    /// <summary>What is wrong with how the CSR was read, or null when nothing is.</summary>
    private static string? Judge(byte[] mutated, CertificateSigningRequestParseResult result)
    {
        if (!result.IsValid)
        {
            return null;
        }

        if (ReferenceNames.OfSigningRequest(mutated) is not IReadOnlySet<string> expected)
        {
            return "accepted a CSR that the platform cannot load with its signature verified, or whose names it cannot decode";
        }

        HashSet<string> read = [.. result.Request.Identifiers.Select(Name)];

        if (!read.SetEquals(expected))
        {
            return $"read the names {string.Join(", ", read.Order())} where the platform reads {string.Join(", ", expected.Order())}";
        }

        var loaded = CertificateRequest.LoadSigningRequest(
            mutated,
            HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

        return KeyFault(result.Request, loaded)
            ?? SubjectFault(loaded.SubjectName, expected)
            ?? InstructionFault(mutated, loaded)
            ?? ExtendedKeyUsagesFault(result.Request, loaded);
    }

    private static string? KeyFault(CertificateSigningRequest request, CertificateRequest loaded)
    {
        byte[] key = loaded.PublicKey.ExportSubjectPublicKeyInfo();

        if (!request.SubjectPublicKeyInfo.AsSpan().SequenceEqual(key))
        {
            return "read a different key than the platform does";
        }

        if (ReferenceKeyShape.Of(key) is not { } reference)
        {
            return "accepted a key the platform cannot import";
        }

        return request.Key.Algorithm == reference.Algorithm && request.Key.RsaKeySize == reference.RsaKeySize
            ? null
            : $"read the key as {request.Key.Describe()} where the platform reads {reference}";
    }

    /// <summary>
    /// A subject the platform reads with a component of several attributes, with a common name that
    /// is none of the names, or with several common names, is one the Certification Authority would
    /// copy into the certificate, and one the issued certificate's verification refuses: the same
    /// judgement holds for both (<see cref="DerCertificateMutationTests"/>).
    /// </summary>
    internal static string? SubjectFault(X500DistinguishedName subject, IReadOnlySet<string> names)
    {
        int commonNames = 0;

        try
        {
            foreach (X500RelativeDistinguishedName component in subject.EnumerateRelativeDistinguishedNames())
            {
                if (component.HasMultipleElements)
                {
                    return "accepted a subject component of several attributes";
                }

                if (component.GetSingleElementType().Value is "2.5.4.3"
                    && component.GetSingleElementValue() is { Length: > 0 } commonName
                    && !names.Contains("dns:" + commonName.ToLowerInvariant())
                    && !(IPAddress.TryParse(commonName, out IPAddress? address) && names.Contains("ip:" + address)))
                {
                    return $"accepted the common name '{commonName}', which is none of the names";
                }

                if (component.GetSingleElementType().Value is "2.5.4.3")
                {
                    commonNames++;
                }
            }
        }
        catch (CryptographicException)
        {
            return "accepted a subject the platform cannot decode";
        }

        return commonNames > 1 ? "accepted a subject with several common names" : null;
    }

    /// <summary>
    /// An attribute or extension that would instruct the Certification Authority, as the platform
    /// reads the request and as the attributes read as DER on their own, so that neither reading
    /// alone decides.
    /// </summary>
    private static string? InstructionFault(byte[] mutated, CertificateRequest loaded)
    {
        HashSet<string> carried = [.. loaded.OtherRequestAttributes.Select(attribute => attribute.Oid!.Value!)];
        carried.UnionWith(loaded.CertificateExtensions.Select(extension => extension.Oid!.Value!));
        AddAttributesReadAsDer(mutated, carried, carried);
        carried.IntersectWith(s_instructions);

        if (carried.Count is not 0)
        {
            return $"accepted a CSR carrying {string.Join(", ", carried.Order())}";
        }

        // The allowlist, as the platform reads the attributes and as they read as DER.
        HashSet<string> attributes = [.. loaded.OtherRequestAttributes.Select(attribute => attribute.Oid!.Value!)];
        AddAttributesReadAsDer(mutated, [], attributes);
        attributes.ExceptWith(s_acceptedAttributes);

        return attributes.Count is 0 ? null : $"accepted a CSR carrying the request attributes {string.Join(", ", attributes.Order())}";
    }

    /// <summary>
    /// Adds the type of every attribute of the CertificationRequestInfo to <paramref name="attributeTypes"/>,
    /// and of every extension in an extension request to <paramref name="carried"/>, as far as they read
    /// as DER; what does not is left to the platform's reading.
    /// </summary>
    private static void AddAttributesReadAsDer(byte[] signingRequest, HashSet<string> carried, HashSet<string> attributeTypes)
    {
        try
        {
            // CertificationRequestInfo ::= SEQUENCE { version, subject, subjectPKInfo, attributes [0] }
            AsnReader info = new AsnReader(signingRequest, AsnEncodingRules.DER).ReadSequence().ReadSequence();
            info.ReadEncodedValue();
            info.ReadEncodedValue();
            info.ReadEncodedValue();
            AsnReader attributes = info.ReadSetOf(skipSortOrderValidation: true, new Asn1Tag(TagClass.ContextSpecific, 0));

            while (attributes.HasData)
            {
                AsnReader attribute = attributes.ReadSequence();
                string type = attribute.ReadObjectIdentifier();
                attributeTypes.Add(type);

                if (type is not ExtensionRequestOid)
                {
                    continue;
                }

                AsnReader values = attribute.ReadSetOf(skipSortOrderValidation: true);

                while (values.HasData)
                {
                    AsnReader extensions = values.ReadSequence();

                    while (extensions.HasData)
                    {
                        carried.Add(extensions.ReadSequence().ReadObjectIdentifier());
                    }
                }
            }
        }
        catch (AsnContentException)
        {
            // Read as far as it goes.
        }
    }

    private static string? ExtendedKeyUsagesFault(CertificateSigningRequest request, CertificateRequest loaded)
    {
        if (ExtendedKeyUsagesOf(loaded) is not IReadOnlySet<string> usages)
        {
            return "accepted a CSR whose extended key usages the platform cannot decode";
        }

        return request.RequestedExtendedKeyUsages.SetEquals(usages)
            ? null
            : $"read the extended key usages {string.Join(", ", request.RequestedExtendedKeyUsages.Order())} where the platform reads {string.Join(", ", usages.Order())}";
    }

    /// <summary>The extended key usages as the platform decodes them, or null when it cannot.</summary>
    private static HashSet<string>? ExtendedKeyUsagesOf(CertificateRequest request)
    {
        try
        {
            return new HashSet<string>(
                request.CertificateExtensions.OfType<X509EnhancedKeyUsageExtension>()
                    .SelectMany(extension => extension.EnhancedKeyUsages.Cast<Oid>())
                    .Select(usage => usage.Value!),
                StringComparer.Ordinal);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static string Name(Identifier identifier) =>
        (identifier.Type is IdentifierType.Dns ? "dns:" : "ip:") + identifier.Value;

    /// <summary>A sample CSR and the key that signs its mutations again.</summary>
    private sealed class SampleRequest : IDisposable
    {
        private readonly IDisposable _key;
        private readonly Func<Mutation, byte[], Mutation> _resign;

        private SampleRequest(byte[] bytes, IDisposable key, Func<Mutation, byte[], Mutation> resign)
        {
            Bytes = bytes;
            _key = key;
            _resign = resign;
        }

        public byte[] Bytes { get; }

        public static SampleRequest Create(string kind)
        {
            switch (kind)
            {
                case "ECDSA P-256 key":
                    return Ecdsa(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256);

                case "ECDSA P-384 key":
                    return Ecdsa(ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384);

                case "ML-DSA-65 key":
                    Assert.SkipUnless(MLDsa.IsSupported, "This host's CNG has no post-quantum support, so no ML-DSA CSR can be signed here.");
                    var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);

                    return new(
                        ResignedSigningRequest.Sign(WithKey(Pattern(), MlDsaSubjectPublicKeyInfo(mlDsa)), mlDsa),
                        mlDsa,
                        (inner, info) => ResignedSigningRequest.Of(inner, info, mlDsa));

                default:
                    var rsa = RSA.Create(WeakRsaKeys.FermatResistantNeighbours());
                    CertificateRequest request = new(new X500DistinguishedName(Subject(kind)), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    Decorate(request, kind);

                    return new(Build(request), rsa, (inner, info) => ResignedSigningRequest.Of(inner, info, rsa));
            }
        }

        public Mutation Resign(Mutation inner, byte[] info) => _resign(inner, info);

        public void Dispose() => _key.Dispose();

        private static SampleRequest Ecdsa(ECCurve curve, HashAlgorithmName hash)
        {
            var ecdsa = ECDsa.Create(curve);

            return new(
                Build(new CertificateRequest(new X500DistinguishedName("CN=www.example.test"), ecdsa, hash)),
                ecdsa,
                (inner, info) => ResignedSigningRequest.Of(inner, info, ecdsa));
        }

        /// <summary>
        /// The CertificationRequestInfo the platform writes for the common sample, made with a
        /// throwaway P-256 key: the platform's writer for ML-DSA keys is still marked for evaluation only.
        /// </summary>
        private static byte[] Pattern()
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            return ResignedSigningRequest.InfoOf(Build(new CertificateRequest(new X500DistinguishedName("CN=www.example.test"), ecdsa, HashAlgorithmName.SHA256)));
        }

        /// <summary>
        /// The key's SubjectPublicKeyInfo, written by hand for the same reason: the identifier of
        /// ML-DSA-65 with the parameters absent, and the encoded public key.
        /// </summary>
        private static byte[] MlDsaSubjectPublicKeyInfo(MLDsa key)
        {
            AsnWriter writer = new(AsnEncodingRules.DER);

            using (writer.PushSequence())
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier("2.16.840.1.101.3.4.3.18");
                }

                writer.WriteBitString(key.ExportMLDsaPublicKey());
            }

            return writer.Encode();
        }

        /// <summary>The CertificationRequestInfo with its SubjectPublicKeyInfo replaced.</summary>
        private static byte[] WithKey(byte[] info, byte[] subjectPublicKeyInfo)
        {
            AsnReader reader = new AsnReader(info, AsnEncodingRules.DER).ReadSequence();
            AsnWriter writer = new(AsnEncodingRules.DER);

            using (writer.PushSequence())
            {
                writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
                writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
                reader.ReadEncodedValue();
                writer.WriteEncodedValue(subjectPublicKeyInfo);
                writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
            }

            return writer.Encode();
        }

        private static string Subject(string kind) => kind switch
        {
            "subject of several components" => "C=DE, ST=Bayern, L=Muenchen, O=Example, OU=Web, OU=Servers, CN=www.example.test, E=hostmaster@example.test",
            "subject component of several attributes" => "O=Example + CN=www.example.test",
            _ => "CN=www.example.test",
        };

        /// <summary>Adds the names and extended key usages every sample asks for, and signs the request.</summary>
        private static byte[] Build(CertificateRequest request)
        {
            SubjectAlternativeNameBuilder names = new();
            names.AddDnsName("www.example.test");
            names.AddDnsName("*.example.test");
            names.AddIpAddress(IPAddress.Parse("192.0.2.10"));
            request.CertificateExtensions.Add(names.Build());
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                [new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2")],
                critical: false));

            return request.CreateSigningRequest();
        }

        /// <summary>The request attributes and further extensions of the attribute and extension samples.</summary>
        private static void Decorate(CertificateRequest request, string kind)
        {
            switch (kind)
            {
                case "Windows client request attributes and extensions":
                    // What certreq and the certificate enrollment API add: the operating system
                    // version, the client information and the key storage provider, and the key
                    // usage, basic constraints and key identifier extensions. None instructs the CA.
                    request.OtherRequestAttributes.Add(Attribute("1.3.6.1.4.1.311.13.2.3", writer => writer.WriteCharacterString(UniversalTagNumber.IA5String, "10.0.26100.2")));
                    request.OtherRequestAttributes.Add(Attribute("1.3.6.1.4.1.311.21.20", writer =>
                    {
                        using (writer.PushSequence())
                        {
                            writer.WriteInteger(5);
                            writer.WriteCharacterString(UniversalTagNumber.UTF8String, "web01.example.test");
                            writer.WriteCharacterString(UniversalTagNumber.UTF8String, "EXAMPLE\\web01$");
                            writer.WriteCharacterString(UniversalTagNumber.UTF8String, "certreq.exe");
                        }
                    }));
                    request.OtherRequestAttributes.Add(Attribute("1.3.6.1.4.1.311.13.2.2", writer =>
                    {
                        using (writer.PushSequence())
                        {
                            writer.WriteInteger(1);
                            writer.WriteCharacterString(UniversalTagNumber.BMPString, "Microsoft Software Key Storage Provider");
                            writer.WriteBitString([]);
                        }
                    }));
                    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true));
                    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: false));
                    request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
                    break;

                case "name-value pair request attribute":
                    request.OtherRequestAttributes.Add(Attribute("1.3.6.1.4.1.311.13.2.1", writer =>
                    {
                        using (writer.PushSequence())
                        {
                            writer.WriteCharacterString(UniversalTagNumber.BMPString, "CertificateTemplate");
                            writer.WriteCharacterString(UniversalTagNumber.BMPString, "WebServer");
                        }
                    }));
                    break;

                case "renewal certificate request attribute":
                    // Outside the allowlist; what it holds does not matter to the reading.
                    request.OtherRequestAttributes.Add(Attribute("1.3.6.1.4.1.311.13.1", writer => writer.WriteNull()));
                    break;

                case "szOID_CERT_EXTENSIONS request attribute":
                    request.OtherRequestAttributes.Add(Attribute("1.3.6.1.4.1.311.2.1.14", writer =>
                    {
                        using (writer.PushSequence())
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier("2.5.29.19");
                            writer.WriteOctetString([0x30, 0x00]);
                        }
                    }));
                    break;

                case "certificate template name extension":
                    request.CertificateExtensions.Add(Extension("1.3.6.1.4.1.311.20.2", writer => writer.WriteCharacterString(UniversalTagNumber.BMPString, "WebServer")));
                    break;
            }
        }

        private static AsnEncodedData Attribute(string oid, Action<AsnWriter> value)
        {
            AsnWriter writer = new(AsnEncodingRules.DER);
            value(writer);

            return new AsnEncodedData(oid, writer.Encode());
        }

        private static X509Extension Extension(string oid, Action<AsnWriter> value)
        {
            AsnWriter writer = new(AsnEncodingRules.DER);
            value(writer);

            return new X509Extension(oid, writer.Encode(), critical: false);
        }
    }
}
