using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence.Schema;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Schema;

/// <summary>
/// Every column's type and comparison is chosen, not inherited from the provider's default: ASCII
/// text is <c>varchar</c> and compares ordinally, text that may carry any character is
/// <c>nvarchar</c>, and a hash is its bytes. Read from the model the migrations are generated from.
/// </summary>
public sealed class ColumnTypesTests
{
    [Fact]
    public void Every_text_column_says_whether_it_is_Unicode()
    {
        // Left unsaid, a column is nvarchar on SQL Server, twice the bytes of what an ASCII value
        // needs. A new column has to choose, so that none slips back to the default unnoticed.
        using AcmeDbContext context = SqlServerContext();

        Assert.All(TextColumns(context), property =>
            Assert.True(property.IsUnicode() is not null, $"{Name(property)} does not say whether it is Unicode."));
    }

    [Fact]
    public void On_SQL_Server_every_ASCII_column_compares_ordinally_and_every_Unicode_one_as_the_database_does()
    {
        using AcmeDbContext context = SqlServerContext();

        Assert.All(TextColumns(context), property =>
            Assert.Equal(property.IsUnicode() is false ? "Latin1_General_100_BIN2" : null, property.GetCollation()));
    }

    [Fact]
    public void On_SQLite_no_column_names_a_collation()
    {
        // SQLite has no collation of that name, and compares ordinally without one.
        using SqliteConnection connection = new("DataSource=:memory:");
        using AcmeDbContext context = new(new DbContextOptionsBuilder<AcmeDbContext>().UseSqlite(connection).ConfigureWarnings(TestDatabaseConnection.FailOnUnorderedRowLimiting).Options);

        Assert.All(TextColumns(context), property => Assert.Null(property.GetCollation()));
    }

    [Fact]
    public void Only_the_names_from_Active_Directory_and_the_Certification_Authority_and_the_error_details_are_Unicode()
    {
        using AcmeDbContext context = SqlServerContext();

        Assert.Equal(
            [
                "Challenge.ErrorDetail",
                "IssuanceRecord.CertificateTemplateName",
                "IssuanceRecord.CertificationAuthorityName",
                "IssuanceRecord.ConfigurationString",
                "Order.CertificateTemplateName",
                "Order.CertificationAuthorityName",
                "Order.ErrorDetail",
                "ServedCertificateTemplate.CertificationAuthorityName",
            ],
            TextColumns(context).Where(property => property.IsUnicode() is true).Select(Name).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData("Account", "Thumbprint", "binary(32)")]
    [InlineData("AccountKeyHistoryEntry", "Thumbprint", "binary(32)")]
    [InlineData("IssuanceRecord", "CertificateThumbprint", "binary(32)")]
    [InlineData("IssuanceRecord", "CsrHash", "binary(32)")]
    [InlineData("IssuanceRecord", "IdentifierSetHash", "binary(32)")]
    [InlineData("IssuanceRecord", "IssuerKeyIdentifier", "varbinary(64)")]
    [InlineData("Order", "CsrHash", "binary(32)")]
    [InlineData("Order", "IdentifierSetHash", "binary(32)")]
    [InlineData("IssuanceRecord", "SerialNumber", "varchar(40)")]
    [InlineData("IssuanceRecord", "Identifiers", "varchar(max)")]
    [InlineData("Account", "PublicKey", "varchar(8000)")]
    [InlineData("Nonce", "Value", "varchar(32)")]
    [InlineData("OrderAuthorizations", "AuthorizationsId", "varchar(32)")]
    [InlineData("OrderAuthorizations", "OrderId", "varchar(32)")]
    public void A_hash_is_stored_as_its_bytes_and_ASCII_text_one_byte_a_character(string entity, string property, string columnType)
    {
        using AcmeDbContext context = SqlServerContext();
        IEntityType entityType = Model(context).GetEntityTypes().Single(type => type.ShortName() == entity);

        Assert.Equal(columnType, entityType.FindProperty(property)!.GetColumnType());
    }

    [Fact]
    public void The_serial_number_and_the_key_identifier_hold_the_longest_the_domain_accepts()
    {
        // One definition of each limit, in the domain, so that the column and the check on the
        // issued certificate cannot drift apart.
        using AcmeDbContext context = SqlServerContext();
        IEntityType records = Model(context).FindEntityType(typeof(IssuanceRecord))!;

        Assert.Equal(IssuanceRecord.MaximumSerialNumberOctets * 2, records.FindProperty(nameof(IssuanceRecord.SerialNumber))!.GetMaxLength());
        Assert.Equal(IssuanceRecord.MaximumKeyIdentifierOctets, records.FindProperty(nameof(IssuanceRecord.IssuerKeyIdentifier))!.GetMaxLength());
    }

    /// <summary>The same context <c>dotnet ef</c> is handed. Nothing connects.</summary>
    private static AcmeDbContext SqlServerContext() => new DesignTimeAcmeDbContextFactory().CreateDbContext([]);

    private static IModel Model(AcmeDbContext context) => context.GetService<IDesignTimeModel>().Model;

    /// <summary>Every column the database holds as text: a string, or a value converted to one, such as an enum.</summary>
    private static IEnumerable<IProperty> TextColumns(AcmeDbContext context) =>
        Model(context).GetEntityTypes()
            .SelectMany(entityType => entityType.GetProperties())
            .Where(property => (property.GetTypeMapping().Converter?.ProviderClrType ?? property.ClrType) == typeof(string));

    private static string Name(IProperty property) => property.DeclaringType.ShortName() + "." + property.Name;
}
