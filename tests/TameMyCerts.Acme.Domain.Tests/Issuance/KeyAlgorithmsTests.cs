using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>The names a Certificate Template states its key algorithm by, as the AD CS console writes them.</summary>
public sealed class KeyAlgorithmsTests
{
    [Theory]
    [InlineData("RSA", KeyAlgorithm.Rsa)]
    [InlineData("rsa", KeyAlgorithm.Rsa)]
    [InlineData("ECDSA_P256", KeyAlgorithm.EcdsaP256)]
    [InlineData("ECDSA_P384", KeyAlgorithm.EcdsaP384)]
    [InlineData("ECDSA_P521", KeyAlgorithm.EcdsaP521)]
    [InlineData("ML-DSA:44", KeyAlgorithm.MlDsa44)]
    [InlineData("ML-DSA:65", KeyAlgorithm.MlDsa65)]
    [InlineData("ML-DSA:87", KeyAlgorithm.MlDsa87)]
    public void Reads_the_names_the_console_writes(string stated, KeyAlgorithm expected)
    {
        Assert.Equal(expected, KeyAlgorithms.FromTemplateName(stated));
    }

    [Theory]
    [InlineData("ECDH_P256", KeyAlgorithm.EcdsaP256)]
    [InlineData("ECDH_P384", KeyAlgorithm.EcdsaP384)]
    [InlineData("ECDH_P521", KeyAlgorithm.EcdsaP521)]
    public void An_ECDH_curve_is_the_same_key_as_the_ECDSA_one_because_the_console_writes_it_for_a_signing_and_encryption_template(
        string stated,
        KeyAlgorithm expected)
    {
        Assert.Equal(expected, KeyAlgorithms.FromTemplateName(stated));
    }

    [Theory]
    [InlineData("DH")]
    [InlineData("DS")]
    [InlineData("ML-KEM:768")]
    [InlineData("ECDSA_P192")]
    public void A_name_no_CSR_can_carry_is_not_an_algorithm(string stated)
    {
        Assert.Null(KeyAlgorithms.FromTemplateName(stated));
    }

    [Fact]
    public void Only_the_ML_DSA_sets_depend_on_the_host()
    {
        Assert.Equal(
            [KeyAlgorithm.MlDsa44, KeyAlgorithm.MlDsa65, KeyAlgorithm.MlDsa87],
            Enum.GetValues<KeyAlgorithm>().Where(KeyAlgorithms.IsMlDsa));
    }

    public static TheoryData<KeyAlgorithm, string> Descriptions => new()
    {
        { KeyAlgorithm.Rsa, "RSA" },
        { KeyAlgorithm.EcdsaP256, "ECDSA P-256" },
        { KeyAlgorithm.EcdsaP384, "ECDSA P-384" },
        { KeyAlgorithm.EcdsaP521, "ECDSA P-521" },
        { KeyAlgorithm.MlDsa44, "ML-DSA-44" },
        { KeyAlgorithm.MlDsa65, "ML-DSA-65" },
        { KeyAlgorithm.MlDsa87, "ML-DSA-87" },
    };

    [Theory]
    [MemberData(nameof(Descriptions))]
    public void Describes_an_algorithm_with_its_curve_or_parameter_set(KeyAlgorithm algorithm, string description)
    {
        Assert.Equal(description, KeyAlgorithms.Describe(algorithm));
    }

    [Fact]
    public void Every_algorithm_has_its_description_pinned()
    {
        Assert.Equal(Enum.GetValues<KeyAlgorithm>(), Descriptions.Select(row => row.Data.Item1));
    }

    [Fact]
    public void An_unknown_algorithm_has_no_description()
    {
        ArgumentOutOfRangeException unknown = Assert.Throws<ArgumentOutOfRangeException>(() => KeyAlgorithms.Describe((KeyAlgorithm)int.MaxValue));
        Assert.StartsWith("Unknown key algorithm.", unknown.Message, StringComparison.Ordinal);
    }
}
