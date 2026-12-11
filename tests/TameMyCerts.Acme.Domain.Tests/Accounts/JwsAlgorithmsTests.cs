using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Domain.Tests.Accounts;

/// <summary>
/// The name table is the one place a JWS algorithm's <c>alg</c> value is written, so it has to
/// cover every algorithm a key can be bound to, and read back what it writes.
/// </summary>
public sealed class JwsAlgorithmsTests
{
    [Fact]
    public void Advertises_the_four_accepted_algorithms_in_their_order()
    {
        Assert.Equal(["RS256", "ES256", "ES384", "ES512"], JwsAlgorithms.Names);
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
    [InlineData("ML-DSA-65")]
    [InlineData("")]
    public void Reads_no_other_name(string name)
    {
        Assert.False(JwsAlgorithms.TryParse(name, out _));
    }
}
