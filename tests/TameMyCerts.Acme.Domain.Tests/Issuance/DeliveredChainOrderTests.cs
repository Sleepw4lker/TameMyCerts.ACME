using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// The chain delivered with an issued certificate does not depend on the order in which the
/// Certification Authority handed its certificates back: each step looks for the issuer of the
/// certificate before it, whatever its place in the PKCS#7. These pin what is delivered today.
/// </summary>
public sealed class DeliveredChainOrderTests : IDisposable
{
    private const string Root = "CN=Root";
    private const string Policy = "CN=Policy";
    private const string Issuing = "CN=Issuing";
    private const string Leaf = "CN=www.example.test";

    private readonly List<IDisposable> _owned = [];

    public void Dispose() => _owned.ForEach(owned => owned.Dispose());

    private T Own<T>(T disposable)
        where T : IDisposable
    {
        _owned.Add(disposable);

        return disposable;
    }

    private SigningKey Key() => Own(new SigningKey());

    private X509Certificate2 Cert(X509Certificate2 certificate) => Own(certificate);

    /// <summary>Every order of the certificates.</summary>
    private static IEnumerable<X509Certificate2[]> Orders(X509Certificate2[] certificates) =>
        certificates.Length <= 1
            ? [certificates]
            : certificates.SelectMany((first, index) =>
                Orders([.. certificates.Where((_, other) => other != index)]).Select(rest => (X509Certificate2[])[first, .. rest]));

    /// <summary>Loads the certificate with the chain the CA handed back and asserts the chain delivered and cached.</summary>
    private static void AssertDelivered(X509Certificate2 leaf, X509Certificate2[] handedBack, params X509Certificate2[] expected)
    {
        using var issued = IssuedCertificate.Load(leaf.RawData, [.. handedBack.Select(certificate => certificate.RawData)]);

        string because = "handed back as " + string.Join(", ", handedBack.Select(certificate => certificate.Subject + " #" + certificate.SerialNumber));
        Assert.True(
            IssuedCertificate.PemChainOf(expected.Select(certificate => certificate.RawData)) == issued.PemChain,
            because + ", delivered " + issued.PemChain);
        Assert.Equal(
            expected.Skip(1).Select(certificate => Convert.ToHexString(SHA256.HashData(certificate.RawData))),
            issued.ChainCertificates.Select(chainCertificate => Convert.ToHexString(chainCertificate.Thumbprint)));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void A_hierarchy_gives_the_same_chain_in_every_order_it_is_handed_back(int tiers)
    {
        SigningKey rootKey = Key();
        SigningKey policyKey = Key();
        SigningKey issuingKey = Key();
        X509Certificate2 root = Cert(rootKey.SelfSigned(Root));
        X509Certificate2 policy = Cert(rootKey.Issue(Policy, policyKey, Root, serialNumber: 2));
        X509Certificate2 issuing = Cert(tiers is 3
            ? policyKey.Issue(Issuing, issuingKey, Policy, serialNumber: 3)
            : rootKey.Issue(Issuing, issuingKey, Root, serialNumber: 3));
        X509Certificate2 leaf = Cert(tiers is 1
            ? rootKey.Issue(Leaf, Key(), Root, certificationAuthority: false, serialNumber: 4)
            : issuingKey.Issue(Leaf, Key(), Issuing, certificationAuthority: false, serialNumber: 4));

        // The root is left out above an intermediate, and delivered when it issued the certificate itself (ADR 0078).
        (X509Certificate2[] handedBack, X509Certificate2[] delivered) = tiers switch
        {
            1 => ((X509Certificate2[])[leaf, root], (X509Certificate2[])[leaf, root]),
            2 => ([leaf, issuing, root], [leaf, issuing]),
            _ => ([leaf, issuing, policy, root], [leaf, issuing, policy]),
        };

        foreach (X509Certificate2[] order in Orders(handedBack))
        {
            AssertDelivered(leaf, order, delivered);
        }
    }

    [Fact]
    public void Certificates_not_on_the_chain_are_not_delivered_in_any_order()
    {
        SigningKey rootKey = Key();
        SigningKey issuingKey = Key();
        SigningKey otherKey = Key();
        X509Certificate2 root = Cert(rootKey.SelfSigned(Root));
        X509Certificate2 issuing = Cert(rootKey.Issue(Issuing, issuingKey, Root, serialNumber: 2));
        X509Certificate2 otherRoot = Cert(otherKey.SelfSigned("CN=Other Root", serialNumber: 3));
        X509Certificate2 otherIssuing = Cert(otherKey.Issue("CN=Other Issuing", Key(), "CN=Other Root", serialNumber: 4));
        X509Certificate2 siblingCa = Cert(rootKey.Issue("CN=Sibling Issuing", Key(), Root, serialNumber: 5));
        X509Certificate2 sibling = Cert(issuingKey.Issue("CN=sibling.example.test", Key(), Issuing, certificationAuthority: false, serialNumber: 6));
        X509Certificate2 leaf = Cert(issuingKey.Issue(Leaf, Key(), Issuing, certificationAuthority: false, serialNumber: 7));

        foreach (X509Certificate2[] order in Orders([otherIssuing, sibling, root, otherRoot, siblingCa, issuing]))
        {
            AssertDelivered(leaf, [leaf, .. order], leaf, issuing);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Certificates_linking_a_root_s_keys_both_ways_are_never_delivered_and_never_loop(bool issuedUnderTheNewKey)
    {
        // After the root renewed with a new key, AD CS links the keys both ways: the root's name,
        // one key, signed by the other. Each link is self-issued, so the walk stops at it.
        SigningKey oldKey = Key();
        SigningKey newKey = Key();
        SigningKey issuingKey = Key();
        X509Certificate2 oldRoot = Cert(oldKey.SelfSigned(Root, serialNumber: 1));
        X509Certificate2 newRoot = Cert(newKey.SelfSigned(Root, serialNumber: 2));
        X509Certificate2 oldToNew = Cert(oldKey.Issue(Root, newKey, Root, serialNumber: 3));
        X509Certificate2 newToOld = Cert(newKey.Issue(Root, oldKey, Root, serialNumber: 4));
        X509Certificate2 issuing = Cert((issuedUnderTheNewKey ? newKey : oldKey).Issue(Issuing, issuingKey, Root, serialNumber: 5));
        X509Certificate2 leaf = Cert(issuingKey.Issue(Leaf, Key(), Issuing, certificationAuthority: false, serialNumber: 6));

        foreach (X509Certificate2[] order in Orders([oldToNew, newToOld, newRoot, oldRoot, issuing, leaf]))
        {
            AssertDelivered(leaf, order, leaf, issuing);
        }

        // Without either root, or without the root of the key that signed the issuing CA, the links
        // are still not delivered.
        foreach (X509Certificate2[] order in Orders([oldToNew, newToOld, issuing]))
        {
            AssertDelivered(leaf, order, leaf, issuing);
        }

        foreach (X509Certificate2[] order in Orders([oldToNew, newToOld, issuedUnderTheNewKey ? oldRoot : newRoot, issuing]))
        {
            AssertDelivered(leaf, order, leaf, issuing);
        }
    }

    [Fact]
    public void Certificates_linking_a_root_s_keys_both_ways_leave_a_root_that_issued_directly_as_the_only_chain_certificate()
    {
        SigningKey oldKey = Key();
        SigningKey newKey = Key();
        X509Certificate2 oldRoot = Cert(oldKey.SelfSigned(Root, serialNumber: 1));
        X509Certificate2 newRoot = Cert(newKey.SelfSigned(Root, serialNumber: 2));
        X509Certificate2 oldToNew = Cert(oldKey.Issue(Root, newKey, Root, serialNumber: 3));
        X509Certificate2 newToOld = Cert(newKey.Issue(Root, oldKey, Root, serialNumber: 4));
        X509Certificate2 leaf = Cert(newKey.Issue(Leaf, Key(), Root, certificationAuthority: false, serialNumber: 5));

        foreach (X509Certificate2[] order in Orders([oldToNew, newToOld, newRoot, oldRoot]))
        {
            AssertDelivered(leaf, order, leaf, newRoot);
        }

        // Without the root of the key that issued the certificate, the link bearing that key is
        // self-issued but not self-signed, so it is no root and the certificate goes alone.
        foreach (X509Certificate2[] order in Orders([oldToNew, newToOld, oldRoot]))
        {
            AssertDelivered(leaf, order, leaf);
        }
    }

    [Fact]
    public void A_missing_intermediate_leaves_the_chain_at_the_certificate_below_it_in_every_order()
    {
        SigningKey rootKey = Key();
        SigningKey policyKey = Key();
        SigningKey issuingKey = Key();
        X509Certificate2 root = Cert(rootKey.SelfSigned(Root));
        X509Certificate2 policy = Cert(rootKey.Issue(Policy, policyKey, Root, serialNumber: 2));
        X509Certificate2 issuing = Cert(policyKey.Issue(Issuing, issuingKey, Policy, serialNumber: 3));
        X509Certificate2 leaf = Cert(issuingKey.Issue(Leaf, Key(), Issuing, certificationAuthority: false, serialNumber: 4));

        // Without the policy CA, the chain stops at the issuing CA, and the root is not delivered.
        foreach (X509Certificate2[] order in Orders([leaf, issuing, root]))
        {
            AssertDelivered(leaf, order, leaf, issuing);
        }

        // Without the issuing CA, nothing above the certificate is delivered.
        foreach (X509Certificate2[] order in Orders([leaf, policy, root]))
        {
            AssertDelivered(leaf, order, leaf);
        }

        // Without the root, the chain is delivered up to the policy CA as it is with it.
        foreach (X509Certificate2[] order in Orders([leaf, issuing, policy]))
        {
            AssertDelivered(leaf, order, leaf, issuing, policy);
        }

        AssertDelivered(leaf, [], leaf);
    }
}
