using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// The extended key usages an Issuance Record keeps: the form renewal reads back to ask for the
/// same usages, so it must not depend on the order the CSR listed them in.
/// </summary>
public sealed class IssuanceRecordExtendedKeyUsagesTests
{
    [Fact]
    public void The_usages_are_kept_in_ascending_ordinal_order_separated_by_single_spaces()
    {
        string kept = IssuanceRecord.JoinExtendedKeyUsages(["1.3.6.1.5.5.7.3.2", "1.3.6.1.4.1.311.20.2.2", "1.3.6.1.5.5.7.3.1"]);

        Assert.Equal("1.3.6.1.4.1.311.20.2.2 1.3.6.1.5.5.7.3.1 1.3.6.1.5.5.7.3.2", kept);
    }
}
