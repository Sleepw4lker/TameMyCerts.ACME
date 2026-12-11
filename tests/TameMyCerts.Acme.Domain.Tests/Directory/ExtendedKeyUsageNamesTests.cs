using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>
/// Extended key usages go by English names from a built-in table, then from the custom Application
/// Policies of the forest, and by their OID alone when neither knows them.
/// </summary>
public sealed class ExtendedKeyUsageNamesTests
{
    [Theory]
    [InlineData("1.3.6.1.5.5.7.3.1", "Server Authentication")]
    [InlineData("1.3.6.1.5.5.7.3.2", "Client Authentication")]
    [InlineData("1.3.6.1.5.5.7.3.3", "Code Signing")]
    [InlineData("1.3.6.1.5.5.7.3.4", "Secure Email")]
    [InlineData("1.3.6.1.5.5.7.3.8", "Time Stamping")]
    [InlineData("1.3.6.1.5.5.7.3.9", "OCSP Signing")]
    [InlineData("1.3.6.1.4.1.311.20.2.2", "Smart Card Logon")]
    [InlineData("1.3.6.1.5.2.3.5", "KDC Authentication")]
    [InlineData("1.3.6.1.5.5.7.3.5", "IP security end system")]
    [InlineData("1.3.6.1.5.5.7.3.6", "IP security tunnel termination")]
    [InlineData("1.3.6.1.5.5.7.3.7", "IP security user")]
    [InlineData("1.3.6.1.5.5.7.3.17", "IP security IKE")]
    [InlineData("1.3.6.1.5.5.8.2.2", "IP security IKE intermediate")]
    [InlineData("1.3.6.1.4.1.311.10.3.12", "Document Signing")]
    [InlineData("1.3.6.1.4.1.311.10.3.4", "Encrypting File System")]
    [InlineData("1.3.6.1.4.1.311.10.3.4.1", "File Recovery")]
    [InlineData("1.3.6.1.4.1.311.20.2.1", "Certificate Request Agent")]
    [InlineData("2.5.29.37.0", "Any Purpose")]
    [InlineData("1.3.6.1.5.5.7.3.13", "EAP over PPP")]
    [InlineData("1.3.6.1.5.5.7.3.14", "EAP over LAN")]
    [InlineData("1.3.6.1.5.5.7.3.21", "Secure Shell client")]
    [InlineData("1.3.6.1.5.5.7.3.22", "Secure Shell server")]
    [InlineData("1.3.6.1.5.2.3.4", "PKINIT Client Authentication")]
    [InlineData("1.3.6.1.4.1.311.10.3.1", "Microsoft Trust List Signing")]
    [InlineData("1.3.6.1.4.1.311.10.3.2", "Microsoft Time Stamping")]
    [InlineData("1.3.6.1.4.1.311.10.3.9", "Root List Signer")]
    [InlineData("1.3.6.1.4.1.311.10.3.10", "Qualified Subordination")]
    [InlineData("1.3.6.1.4.1.311.10.3.11", "Key Recovery")]
    [InlineData("1.3.6.1.4.1.311.10.3.13", "Lifetime Signing")]
    [InlineData("1.3.6.1.4.1.311.21.5", "Private Key Archival")]
    [InlineData("1.3.6.1.4.1.311.21.6", "Key Recovery Agent")]
    [InlineData("1.3.6.1.4.1.311.21.19", "Directory Service Email Replication")]
    public void The_well_known_usages_have_their_English_names(string oid, string name)
    {
        ExtendedKeyUsage usage = ExtendedKeyUsageNames.BuiltIn.Resolve(oid);

        Assert.Equal(oid, usage.Oid);
        Assert.Equal(name, usage.Name);
        Assert.Equal(name, usage.Text);
    }

    [Fact]
    public void A_custom_Application_Policy_goes_by_its_display_name()
    {
        ExtendedKeyUsageNames names = new(new Dictionary<string, string> { ["1.3.6.1.4.1.99999.1"] = "Contoso Badge Reader" });

        Assert.Equal("Contoso Badge Reader", names.Resolve("1.3.6.1.4.1.99999.1").Name);
        Assert.Equal("Server Authentication", names.Resolve("1.3.6.1.5.5.7.3.1").Name);
    }

    [Fact]
    public void A_built_in_name_cannot_be_renamed_by_a_custom_policy()
    {
        ExtendedKeyUsageNames names = new(new Dictionary<string, string> { ["1.3.6.1.5.5.7.3.1"] = "Not what it is" });

        Assert.Equal("Server Authentication", names.Resolve("1.3.6.1.5.5.7.3.1").Name);
    }

    [Fact]
    public void An_unknown_usage_shows_its_OID_alone()
    {
        ExtendedKeyUsage usage = ExtendedKeyUsageNames.BuiltIn.Resolve("1.2.3.4");

        Assert.Null(usage.Name);
        Assert.Equal("1.2.3.4", usage.Text);
    }

    [Fact]
    public void The_table_has_no_name_twice_and_no_blank_name()
    {
        Assert.All(ExtendedKeyUsageNames.WellKnown, pair => Assert.False(string.IsNullOrWhiteSpace(pair.Value)));
        Assert.Equal(ExtendedKeyUsageNames.WellKnown.Count, ExtendedKeyUsageNames.WellKnown.Values.Distinct().Count());
    }

    [Fact]
    public void A_null_set_of_policies_is_refused()
    {
        Assert.Throws<ArgumentNullException>(() => new ExtendedKeyUsageNames(null!));
    }
}
