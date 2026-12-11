using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// The issuer's and the certificate's own key identifiers, read from the authority and subject key
/// identifier extensions without throwing on one that is not valid DER.
/// </summary>
public sealed class KeyIdentifiersTests
{
    private static X509Extension AuthorityKeyIdentifier(string value) =>
        new(KeyIdentifiers.AuthorityKeyIdentifierOid, Convert.FromHexString(value), critical: false);

    private static X509Extension SubjectKeyIdentifier(string value) =>
        new(KeyIdentifiers.SubjectKeyIdentifierOid, Convert.FromHexString(value), critical: false);

    [Fact]
    public void Reads_the_key_identifier_of_an_authority_key_identifier_that_names_the_issuer_and_serial_number_as_well()
    {
        var extension = X509AuthorityKeyIdentifierExtension.Create(
            [0x0A, 0x1B, 0x2C], new X500DistinguishedName("CN=Issuing CA, O=Example"), [0x01, 0x02]);

        Assert.True(KeyIdentifiers.TryReadAuthorityKeyIdentifier([extension], out string? keyIdentifier));
        Assert.Equal("0A1B2C", keyIdentifier);
    }

    [Theory]
    [InlineData("30038001AB", "AB")]
    [InlineData("3000", null)]
    [InlineData("3003820101", null)]
    public void Reads_what_an_authority_key_identifier_holds_of_its_optional_fields(string value, string? expected)
    {
        // A key identifier alone; none of the three fields; a serial number alone.
        Assert.True(KeyIdentifiers.TryReadAuthorityKeyIdentifier([AuthorityKeyIdentifier(value)], out string? keyIdentifier));
        Assert.Equal(expected, keyIdentifier);
    }

    [Fact]
    public void An_authority_key_identifier_naming_only_the_issuer_and_serial_number_gives_no_key_identifier()
    {
        var extension = X509AuthorityKeyIdentifierExtension.CreateFromIssuerNameAndSerialNumber(
            new X500DistinguishedName("CN=Issuing CA"), [0x05]);

        Assert.True(KeyIdentifiers.TryReadAuthorityKeyIdentifier([extension], out string? keyIdentifier));
        Assert.Null(keyIdentifier);
    }

    [Theory]
    [InlineData("040100")]
    [InlineData("3005800301")]
    [InlineData("30038001AB0000")]
    [InlineData("30058001AB8300")]
    [InlineData("3004A1020405")]
    [InlineData("30068201018001AB")]
    [InlineData("30088001ABA1003300")]
    public void An_authority_key_identifier_that_is_not_valid_DER_is_reported_and_gives_no_key_identifier(string value)
    {
        // An OCTET STRING instead of the SEQUENCE; one cut off; bytes after it; a field tagged
        // other than [0] to [2]; an issuer whose GeneralNames run past it; the fields out of order;
        // and a SEQUENCE where the serial number belongs.
        Assert.False(KeyIdentifiers.TryReadAuthorityKeyIdentifier([AuthorityKeyIdentifier(value)], out string? keyIdentifier));
        Assert.Null(keyIdentifier);
    }

    [Fact]
    public void Of_several_authority_key_identifiers_the_first_key_identifier_is_the_one()
    {
        X509Extension[] extensions = [AuthorityKeyIdentifier("3000"), AuthorityKeyIdentifier("30038001AB"), AuthorityKeyIdentifier("30038001CD")];

        Assert.True(KeyIdentifiers.TryReadAuthorityKeyIdentifier(extensions, out string? keyIdentifier));
        Assert.Equal("AB", keyIdentifier);
    }

    [Fact]
    public void One_unreadable_authority_key_identifier_among_several_leaves_no_key_identifier()
    {
        X509Extension[] extensions = [AuthorityKeyIdentifier("30038001AB"), AuthorityKeyIdentifier("040100")];

        Assert.False(KeyIdentifiers.TryReadAuthorityKeyIdentifier(extensions, out string? keyIdentifier));
        Assert.Null(keyIdentifier);
    }

    [Fact]
    public void Without_the_extension_there_is_no_key_identifier_and_nothing_is_wrong()
    {
        X509Extension keyUsage = new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true);

        Assert.True(KeyIdentifiers.TryReadAuthorityKeyIdentifier([keyUsage], out string? issuer));
        Assert.True(KeyIdentifiers.TryReadSubjectKeyIdentifier([keyUsage], out string? subject));
        Assert.Null(issuer);
        Assert.Null(subject);
    }

    [Fact]
    public void Reads_a_subject_key_identifier()
    {
        X509SubjectKeyIdentifierExtension extension = new("0A1B2C", critical: false);

        Assert.True(KeyIdentifiers.TryReadSubjectKeyIdentifier([extension], out string? keyIdentifier));
        Assert.Equal("0A1B2C", keyIdentifier);
    }

    [Theory]
    [InlineData("3000")]
    [InlineData("0401AB00")]
    [InlineData("0402AB")]
    public void A_subject_key_identifier_that_is_not_valid_DER_is_reported_and_gives_no_key_identifier(string value)
    {
        // A SEQUENCE where the OCTET STRING belongs; bytes after it; and one cut off.
        Assert.False(KeyIdentifiers.TryReadSubjectKeyIdentifier([SubjectKeyIdentifier(value)], out string? keyIdentifier));
        Assert.Null(keyIdentifier);
    }
}
