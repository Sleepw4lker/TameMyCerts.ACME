using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using TameMyCerts.Acme.Persistence.Schema;

namespace TameMyCerts.Acme.Persistence.Tests.Schema;

/// <summary>
/// A failed nightly lab run exports every table of the database into its artifacts, and blanks only
/// the columns whose names say they hold a secret (see the remarks on <see cref="AcmeDbContext"/>).
/// This keeps a secret from reaching those artifacts under a name the export does not recognise.
/// </summary>
public sealed class DatabaseExportTests
{
    /// <summary>
    /// The columns <c>Export-AcmeLogs.ps1</c> of TameMyCerts-Pester-Tests writes as
    /// <c>&lt;redacted&gt;</c>: its <c>-SecretColumnPattern</c>, applied with PowerShell's
    /// <c>-match</c>, which is case-insensitive and matches anywhere in the name.
    /// </summary>
    private static readonly Regex s_blankedByTheExport =
        new("Secret|Hmac|Password|PrivateKey", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>Names that suggest secret material: wider than what the export blanks, on purpose.</summary>
    private static readonly Regex s_suggestsASecret =
        new("Key|Token|Secret|Hmac|Password|Credential", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>
    /// Columns whose names suggest a secret but which the export may write as they are, each with
    /// the reason. A column holding secret material does not belong here unless the export
    /// excludes its table, and the reason then says so.
    /// </summary>
    private static readonly Dictionary<string, string> s_allowed = new(StringComparer.Ordinal)
    {
        ["Accounts.PublicKey"] = "The Account's public key as a JWK; the private key never reaches the ACME Server.",
        ["Challenges.Token"] = "The challenge token, sent to the client in the challenge and served by it for anyone to fetch (RFC 8555 section 8).",
        ["IssuanceRecords.IssuerKeyIdentifier"] = "The authority key identifier of an issued certificate, which the certificate carries in the clear.",
        ["IssuanceRecords.KeyAlgorithmOid"] = "The algorithm of the key the CSR was for, which the certificate carries in the clear.",
        ["IssuanceRecords.RequestedExtendedKeyUsages"] = "The extended key usage OIDs the CSR asked for; a usage, not a key.",
        ["IssuanceRecords.RsaKeySize"] = "The modulus size in bits of the CSR's RSA key, which the certificate carries in the clear.",
    };

    [Fact]
    public void Every_column_whose_name_suggests_a_secret_is_blanked_by_the_export_or_allowed_with_a_reason()
    {
        using AcmeDbContext context = SqlServerContext();

        string[] unaccounted = [.. Columns(context)
            .Where(column => s_suggestsASecret.IsMatch(column.Name))
            .Where(column => !s_blankedByTheExport.IsMatch(column.Name))
            .Select(Name)
            .Where(name => !s_allowed.ContainsKey(name))];

        Assert.True(
            unaccounted.Length == 0,
            "The lab exports every table of a failed run into its artifacts, and these columns' names suggest secret material "
            + $"the export would not blank: {string.Join(", ", unaccounted)}. Read the remarks on AcmeDbContext: rename the "
            + "column to match the export's pattern, or, if it holds no secret or the export excludes its table, allow it "
            + "in DatabaseExportTests with the reason.");
    }

    [Fact]
    public void Every_allowed_column_still_exists_and_still_needs_its_reason()
    {
        // An entry left behind when its column is renamed or dropped would let a new column of
        // the same name through unread.
        using AcmeDbContext context = SqlServerContext();
        string[] needingAReason = [.. Columns(context)
            .Where(column => s_suggestsASecret.IsMatch(column.Name) && !s_blankedByTheExport.IsMatch(column.Name))
            .Select(Name)];

        Assert.All(s_allowed.Keys, name => Assert.Contains(name, needingAReason));
    }

    /// <summary>The same context <c>dotnet ef</c> is handed. Nothing connects.</summary>
    private static AcmeDbContext SqlServerContext() => new DesignTimeAcmeDbContextFactory().CreateDbContext([]);

    /// <summary>Every column of every table, as SQL Server names them, join tables included.</summary>
    private static IEnumerable<IColumn> Columns(AcmeDbContext context) =>
        context.GetService<IDesignTimeModel>().Model.GetRelationalModel().Tables.SelectMany(table => table.Columns);

    private static string Name(IColumn column) => column.Table.Name + "." + column.Name;
}
