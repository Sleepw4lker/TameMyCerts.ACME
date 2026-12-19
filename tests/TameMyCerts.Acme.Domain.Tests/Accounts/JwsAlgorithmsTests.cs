using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Accounts;

/// <summary>
/// The name table is the one place a JWS algorithm's <c>alg</c> value is written, so it has to
/// cover every algorithm a key can be bound to, and read back what it writes.
/// </summary>
public sealed class JwsAlgorithmsTests
{
    [Fact]
    public void Knows_seven_algorithms_with_ML_DSA_appended_after_the_four_of_the_first_release()
    {
        // Appended, so a client that reads the list of v1.0 finds its entries where they were (ADR 0113).
        Assert.Equal(["RS256", "ES256", "ES384", "ES512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], JwsAlgorithms.Names);
    }

    [Fact]
    public void Accepts_and_advertises_every_algorithm_on_a_host_that_can_verify_them_all()
    {
        FakeKeyAlgorithmSupport support = new();

        Assert.Equal(JwsAlgorithms.Names, JwsAlgorithms.NamesAcceptedWith(support));
        Assert.All(Enum.GetValues<JwsAlgorithm>(), algorithm => Assert.True(JwsAlgorithms.IsAcceptedWith(algorithm, support)));
    }

    [Fact]
    public void Neither_accepts_nor_advertises_ML_DSA_on_a_host_without_post_quantum_CNG()
    {
        FakeKeyAlgorithmSupport support = new();
        support.Unverifiable.UnionWith([KeyAlgorithm.MlDsa44, KeyAlgorithm.MlDsa65, KeyAlgorithm.MlDsa87]);

        Assert.Equal(["RS256", "ES256", "ES384", "ES512"], JwsAlgorithms.NamesAcceptedWith(support));
        Assert.True(JwsAlgorithms.IsAcceptedWith(JwsAlgorithm.ES512, support));
        Assert.False(JwsAlgorithms.IsAcceptedWith(JwsAlgorithm.MlDsa44, support));
        Assert.False(JwsAlgorithms.IsAcceptedWith(JwsAlgorithm.MlDsa65, support));
        Assert.False(JwsAlgorithms.IsAcceptedWith(JwsAlgorithm.MlDsa87, support));
    }

    [Theory]
    [InlineData(KeyAlgorithm.Rsa, "RS256")]
    [InlineData(KeyAlgorithm.EcdsaP256, "ES256")]
    [InlineData(KeyAlgorithm.EcdsaP384, "ES384")]
    [InlineData(KeyAlgorithm.EcdsaP521, "ES512")]
    [InlineData(KeyAlgorithm.MlDsa44, "ML-DSA-44")]
    [InlineData(KeyAlgorithm.MlDsa65, "ML-DSA-65")]
    [InlineData(KeyAlgorithm.MlDsa87, "ML-DSA-87")]
    public void Each_algorithm_is_accepted_exactly_when_the_host_can_verify_its_key_algorithm(KeyAlgorithm unverifiable, string name)
    {
        FakeKeyAlgorithmSupport support = new();
        support.Unverifiable.Add(unverifiable);
        Assert.True(JwsAlgorithms.TryParse(name, out JwsAlgorithm algorithm));

        Assert.False(JwsAlgorithms.IsAcceptedWith(algorithm, support));
        Assert.Equal(JwsAlgorithms.Names.Where(other => other != name), JwsAlgorithms.NamesAcceptedWith(support));
    }

    [Fact]
    public void Names_every_algorithm_a_key_can_be_bound_to_once()
    {
        Assert.Equal(
            Enum.GetValues<JwsAlgorithm>().Select(JwsAlgorithms.NameOf),
            JwsAlgorithms.Names);
    }

    [Fact]
    public void Reads_back_every_name_it_advertises_to_the_algorithm_it_names()
    {
        Assert.All(JwsAlgorithms.Names, name =>
        {
            Assert.True(JwsAlgorithms.TryParse(name, out JwsAlgorithm algorithm));
            Assert.Equal(name, JwsAlgorithms.NameOf(algorithm));
        });
    }

    [Theory]
    [InlineData("es256")]
    [InlineData("RS512")]
    [InlineData("EdDSA")]
    [InlineData("ml-dsa-65")]
    [InlineData("ML-DSA-128")]
    [InlineData("HashML-DSA-65")]
    [InlineData("")]
    public void Reads_no_other_name(string name)
    {
        Assert.False(JwsAlgorithms.TryParse(name, out _));
    }
}
