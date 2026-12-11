using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>What a Certificate Template says about the key it issues for, and which CSR keys that admits.</summary>
public sealed class TemplateKeyRequirementTests
{
    private static KeyShape Rsa(int bits) => new(KeyAlgorithm.Rsa, "1.2.840.113549.1.1.1", bits);

    private static KeyShape P256 => new(KeyAlgorithm.EcdsaP256, "1.2.840.10045.2.1", 0);

    [Fact]
    public void An_RSA_template_accepts_RSA_keys_of_at_least_its_minimum_size_and_nothing_else()
    {
        TemplateKeyRequirement rsa = TestTemplates.Key(KeyAlgorithm.Rsa, 2048);

        Assert.True(rsa.Accepts(Rsa(2048)));
        Assert.True(rsa.Accepts(Rsa(4096)));
        Assert.False(rsa.Accepts(Rsa(1024)));
        Assert.False(rsa.Accepts(P256));
        Assert.Equal("RSA of at least 2048 bits", rsa.Describe());
    }

    [Fact]
    public void An_ECDSA_template_accepts_its_curve_exactly_and_ignores_the_minimum_key_size()
    {
        TemplateKeyRequirement p256 = TestTemplates.Key(KeyAlgorithm.EcdsaP256, 4096);

        Assert.True(p256.Accepts(P256));
        Assert.False(p256.Accepts(new KeyShape(KeyAlgorithm.EcdsaP384, "1.2.840.10045.2.1", 0)));
        Assert.False(p256.Accepts(Rsa(4096)));
        Assert.Equal("ECDSA P-256", p256.Describe());
    }

    [Fact]
    public void A_template_stating_no_algorithm_accepts_nothing_and_says_so()
    {
        TemplateKeyRequirement none = new(string.Empty, null, 2048, VerifiableOnThisHost: true);

        Assert.False(none.Accepts(Rsa(2048)));
        Assert.Equal("no stated algorithm", none.Describe());
    }

    [Fact]
    public void A_template_stating_an_algorithm_no_CSR_can_carry_accepts_nothing_and_names_what_it_stated()
    {
        TemplateKeyRequirement dh = new("DH", null, 2048, VerifiableOnThisHost: true);

        Assert.False(dh.Accepts(Rsa(2048)));
        Assert.False(dh.Accepts(new KeyShape(null, "1.2.840.10046.2.1", 0)));
        Assert.Equal("DH", dh.Describe());
    }
}
