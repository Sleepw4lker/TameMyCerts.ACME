using System.Numerics;

namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>What makes an RSA public key a real key, wherever the ACME Server meets one.</summary>
public sealed class RsaPublicKeyRuleTests
{
    [Fact]
    public void A_modulus_of_zero_is_refused_as_not_positive_rather_than_as_even()
    {
        string? fault = RsaPublicKeyRule.Fault(BigInteger.Zero, 65537, RsaPublicKeyRule.MinimumCertificateExponent);

        Assert.Equal("The RSA modulus must be positive.", fault);
    }
}
