using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// Seeded mutations of a subject alternative name extension's DER, delivered the way a client's
/// bytes arrive: undecoded, from a CSR loaded with its extensions. Whatever they are, the only
/// refusal is the documented one, a fault returned rather than an exception, and names that are
/// read are exactly the names the platform's own decoder finds.
/// </summary>
public sealed class SubjectAlternativeNamesMutationTests
{
    [Fact]
    public void Mutated_subject_alternative_names_are_read_exactly_or_refused_and_never_throw()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        SubjectAlternativeNameBuilder builder = new();
        builder.AddDnsName("www.example.test");
        builder.AddDnsName("*.example.test");
        builder.AddIpAddress(IPAddress.Parse("192.0.2.10"));
        builder.AddIpAddress(IPAddress.Parse("2001:db8::1"));
        byte[] sample = builder.Build().RawData;
        MutationFindings findings = new();
        int read = 0;

        IEnumerable<Mutation> mutations = Mutator.Bytes(sample, 9119, 400)
            .Concat(Mutator.Truncations(sample, 32))
            .Concat(Mutator.DerLengths(sample, 9120, 200));

        foreach (Mutation mutation in mutations)
        {
            byte[] mutated = mutation.Apply(sample);

            findings.Check(mutation, mutated, () =>
            {
                string? fault = Judge(key, mutated, out bool wasRead);
                read += wasRead ? 1 : 0;

                return fault;
            });
        }

        findings.AssertNone(minimum: 600);

        // Extensions whose names are read are the ones the oracle judges: a reader that refused them
        // all would leave it unrun.
        Assert.InRange(read, 35, findings.Checked);
    }

    private static string? Judge(ECDsa key, byte[] mutated, out bool namesRead)
    {
        namesRead = false;
        X509Extension[] extensions;

        try
        {
            extensions = [.. CertificateRequest.LoadSigningRequest(
                TestPki.SigningRequestWithRawNames(key, mutated),
                HashAlgorithmName.SHA256,
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions).CertificateExtensions];
        }
        catch (CryptographicException)
        {
            // The platform will not carry these bytes in a CSR at all, so they never reach the reader.
            return null;
        }

        if (SubjectAlternativeNames.TryRead(extensions, out IReadOnlySet<Identifier> identifiers) is not null)
        {
            return null;
        }

        namesRead = true;

        if (ReferenceNames.OfExtension(mutated) is not IReadOnlySet<string> expected)
        {
            return "read names from an extension the platform cannot decode";
        }

        HashSet<string> read = [.. identifiers.Select(identifier => (identifier.Type is IdentifierType.Dns ? "dns:" : "ip:") + identifier.Value)];

        return read.SetEquals(expected)
            ? null
            : $"read the names {string.Join(", ", read.Order())} where the platform reads {string.Join(", ", expected.Order())}";
    }
}
