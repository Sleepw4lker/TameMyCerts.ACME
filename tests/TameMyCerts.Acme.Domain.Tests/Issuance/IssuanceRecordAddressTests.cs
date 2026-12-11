using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// Where the Certification Authority that issued a certificate is asked now (ADR 0022): found by its
/// name among the configuration strings ADCS lists today, so that one moved to another host is
/// asked there, and the address stored at issuance when nothing better is known.
/// </summary>
public sealed class IssuanceRecordAddressTests
{
    private const string Stored = "ca.example.test\\CONTOSO-ISSUING-CA";

    private static readonly DateTime s_issuedAt = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private static IssuanceRecord Record() => new()
    {
        Id = "record",
        OrderId = "order",
        AccountId = "account",
        Identifiers = "dns:www.example.test",
        IdentifierSetHash = "hash",
        CertificationAuthorityName = "CONTOSO-ISSUING-CA",
        CertificateTemplateName = "AcmeWebServer",
        CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
        TemplateRevision = 1,
        TemplateOverlapPeriod = TimeSpan.FromDays(42),
        RenewalWindowOpensAtUtc = s_issuedAt.AddYears(1).AddDays(-42),
        KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
        RsaKeySize = 0,
        RequestedExtendedKeyUsages = "",
        ProfileNamed = false,
        ConfigurationString = Stored,
        RequestId = 4711,
        SerialNumber = "1A",
        CertificateThumbprint = "thumbprint",
        CsrHash = "csr",
        IssuedAtUtc = s_issuedAt,
        NotAfterUtc = s_issuedAt.AddYears(1),
    };

    [Fact]
    public void With_none_listed_under_the_name_the_stored_address_is_the_answer()
    {
        Assert.Same(Stored, Record().CurrentConfigurationString([]));
    }

    [Fact]
    public void A_CA_still_listed_at_the_stored_address_is_asked_there()
    {
        Assert.Same(Stored, Record().CurrentConfigurationString([Stored]));
    }

    [Fact]
    public void The_stored_address_spelt_in_another_case_is_the_same_address()
    {
        // A host name is not case-sensitive: the directory spelling it differently is no move.
        Assert.Same(Stored, Record().CurrentConfigurationString(["CA.EXAMPLE.TEST\\CONTOSO-ISSUING-CA"]));
    }

    [Fact]
    public void A_CA_moved_to_another_host_is_asked_at_its_new_address()
    {
        Assert.Equal(
            "ca2.example.test\\CONTOSO-ISSUING-CA",
            Record().CurrentConfigurationString(["ca2.example.test\\CONTOSO-ISSUING-CA"]));
    }

    [Fact]
    public void Of_several_listed_under_the_name_the_stored_address_wins_when_it_is_among_them()
    {
        Assert.Same(
            Stored,
            Record().CurrentConfigurationString(["a.example.test\\CONTOSO-ISSUING-CA", Stored]));
    }

    [Theory]
    [InlineData("ca3.example.test\\CONTOSO-ISSUING-CA", "CA2.example.test\\CONTOSO-ISSUING-CA")]
    [InlineData("CA2.example.test\\CONTOSO-ISSUING-CA", "ca3.example.test\\CONTOSO-ISSUING-CA")]
    public void Of_several_new_addresses_the_first_in_ordinal_order_ignoring_case_is_asked_whatever_order_they_were_listed_in(
        string first,
        string second)
    {
        Assert.Equal("CA2.example.test\\CONTOSO-ISSUING-CA", Record().CurrentConfigurationString([first, second]));
    }
}
