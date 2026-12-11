using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>
/// Which Servable templates refuse the keys of unexpired certificates issued from them, from the
/// counts the Issuance Records give (ADR 0012): the template by OID, the keys by what it accepts.
/// </summary>
public sealed class IssuedKeysNoLongerAcceptedTests
{
    private const string Rsa = "1.2.840.113549.1.1.1";
    private const string EcdsaP256 = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7";
    private const string EcdsaP384 = "1.2.840.10045.2.1 on curve 1.3.132.0.34";

    private static IssuedKeyCount Count(string template, string algorithm, int size, int certificates) =>
        new(TestOids.For(template), algorithm, size, certificates);

    [Fact]
    public void A_template_refusing_some_keys_is_named_with_those_keys_ordered_and_their_certificates_summed()
    {
        CertificateTemplate web = TestTemplates.Servable("Web", algorithm: KeyAlgorithm.Rsa, minimumRsaKeySize: 3072);

        RefusedIssuedKeys refused = Assert.Single(IssuedKeysNoLongerAccepted.Find(
            [web],
            [
                Count("Web", Rsa, 2048, 3),
                Count("Web", Rsa, 4096, 7),
                Count("Web", EcdsaP256, 0, 2),
                Count("Web", Rsa, 1024, 1),
                Count("Other", Rsa, 1024, 5),
            ]));

        Assert.Same(web, refused.Template);
        Assert.Equal("ECDSA P-256 keys or RSA keys of 1024 bits or RSA keys of 2048 bits", refused.KeysText);
        Assert.Equal(6, refused.Certificates);
    }

    [Fact]
    public void A_template_accepting_every_key_issued_from_it_and_one_whose_OID_is_shared_are_not_named()
    {
        CertificateTemplate accepting = TestTemplates.Servable("Accepting", algorithm: KeyAlgorithm.EcdsaP256);
        CertificateTemplate shared = TestTemplates.Servable("Shared", algorithm: KeyAlgorithm.EcdsaP256) with { OidShared = true };

        Assert.Empty(IssuedKeysNoLongerAccepted.Find(
            [accepting, shared],
            [Count("Accepting", EcdsaP256, 0, 4), Count("Shared", EcdsaP384, 0, 4)]));
    }

    [Theory]
    [InlineData(Rsa, 2048, "RSA keys of 2048 bits")]
    [InlineData(EcdsaP384, 0, "ECDSA P-384 keys")]
    [InlineData("1.3.101.112", 0, "keys of the algorithm 1.3.101.112")]
    public void A_kind_of_key_is_phrased_by_its_algorithm_and_an_RSA_key_by_its_size_too(string algorithm, int size, string phrase) =>
        Assert.Equal(phrase, IssuedKeysNoLongerAccepted.Phrase(KeyShape.Recorded(algorithm, size)));

    [Fact]
    public void The_warning_counts_certificates_and_Accounts_in_the_singular_and_the_plural()
    {
        RefusedIssuedKeys one = new(TestTemplates.Servable("Web"), [KeyShape.Recorded(EcdsaP384, 0)], 1);
        RefusedIssuedKeys many = one with { Certificates = 4 };

        TemplateSelectionWarning single = one.Warning(1);

        Assert.Equal("TemplateNoLongerAcceptsIssuedKeys", single.Warning);
        Assert.Equal(
            "Certificate Template 'Web' no longer accepts ECDSA P-384 keys, and 1 unexpired certificate issued from it to 1 Account " +
            "holds such a key. A client that renews with its key, as one that reuses its key does, is refused, and renewal " +
            "information does not advise it to renew. Reconfigure those clients for a key the template accepts, or restore the " +
            "template's key settings and move the clients with a successor instead.",
            single.Detail);
        Assert.StartsWith(
            "Certificate Template 'Web' no longer accepts ECDSA P-384 keys, and 4 unexpired certificates issued from it to 2 Accounts hold such a key.",
            many.Warning(2).Detail,
            StringComparison.Ordinal);
    }
}
