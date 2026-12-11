using System.Security.Cryptography;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// The guard that keeps the ML-DSA tests running where they are meant to run.
/// </summary>
/// <remarks>
/// Every test that signs or verifies with ML-DSA skips on a host whose CNG has no post-quantum
/// support, so that a development host without it still runs the suite. On the CI runner a skip
/// would hide the ML-DSA paths behind a green gate, so the test job sets
/// <see cref="RequiredVariable"/> and this test fails there when the support is missing.
/// </remarks>
public sealed class PostQuantumHostTests
{
    public const string RequiredVariable = "TAMEMYCERTS_ACME_TEST_REQUIRE_POST_QUANTUM";

    [Fact]
    public void A_host_required_to_have_post_quantum_CNG_has_it()
    {
        bool required = string.Equals(Environment.GetEnvironmentVariable(RequiredVariable), "true", StringComparison.OrdinalIgnoreCase);
        Assert.SkipUnless(required, $"Set {RequiredVariable} to true to fail where the ML-DSA tests would skip.");

        bool supported = MLDsa.IsSupported;

        Assert.True(supported, "This host's CNG has no post-quantum support, so every ML-DSA test skipped here. It needs Windows 11 24H2 or later, or Windows Server 2025 with the November 2025 update or later.");
    }
}
