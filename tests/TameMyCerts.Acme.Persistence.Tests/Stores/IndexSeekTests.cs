using System.Data.Common;
using System.Xml.Linq;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// The lookups by a hash, an identifier or a serial number still seek their index on SQL Server
/// now that a hash is stored as bytes and text as ASCII: the store converts the value it is given
/// as the column was, so the parameter has the column's type and no conversion forces a scan. The
/// plan is SQL Server's own, read with <c>SHOWPLAN_XML</c> for the very statement the store sent,
/// on the server the SQL Server tier provides.
/// </summary>
public sealed class IndexSeekTests : IDisposable
{
    private const int Records = 200;

    /// <summary>The most Orders a page of the list holds, as the ACME Server asks for them (AcmeOrdersDocument.PageSize).</summary>
    private const int OrdersPageSize = 100;

    private static readonly DateTime s_noon = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly XNamespace s_showplan = "http://schemas.microsoft.com/sqlserver/2004/07/showplan";

    private readonly TestDatabase _database = new();
    private readonly LastCommand _lastCommand = new();

    public void Dispose() => _database.Dispose();

    [Fact]
    public async Task Revocation_finds_a_record_by_its_certificate_thumbprint_with_an_index_seek()
    {
        await SeedAsync();

        await new IssuanceRecordStore(Context(), _database.Options())
            .FindByCertificateThumbprintAsync(Thumbprint(7), TestContext.Current.CancellationToken);

        await AssertSeeksAsync("IssuanceRecords", "IX_IssuanceRecords_CertificateThumbprint");
    }

    [Fact]
    public async Task Renewal_information_finds_a_record_by_issuer_key_identifier_and_serial_number_with_an_index_seek()
    {
        await SeedAsync();

        await new IssuanceRecordStore(Context(), _database.Options())
            .FindByIssuerKeyIdentifierAndSerialNumberAsync(KeyIdentifier(7), SerialNumber(7), TestContext.Current.CancellationToken);

        await AssertSeeksAsync("IssuanceRecords", "IX_IssuanceRecords_IssuerKeyIdentifier_SerialNumber");
    }

    [Fact]
    public async Task The_duplicate_certificate_limit_counts_by_Identifier_set_hash_with_an_index_seek()
    {
        await SeedAsync();

        await new IssuanceRecordStore(Context(), _database.Options())
            .IssuedSinceAsync(TestHashes.LowercaseHex("set-7"), s_noon.AddDays(-7), TestContext.Current.CancellationToken);

        await AssertSeeksAsync("IssuanceRecords", "IX_IssuanceRecords_IdentifierSetHash_IssuedAtUtc");
    }

    [Fact]
    public async Task A_renewal_of_a_held_Identifier_set_finds_its_record_by_Identifier_set_hash_or_Account_with_an_index_seek()
    {
        // Both columns are indexed and both are selective, so SQL Server picks whichever its
        // statistics favour: here every Account holds one record, and it seeks the Account's index.
        await SeedAsync();

        await new IssuanceRecordStore(Context(), _database.Options())
            .FindRenewableAsync("account-7", TestHashes.LowercaseHex("set-7"), s_noon, TestContext.Current.CancellationToken);

        await AssertSeeksAsync("IssuanceRecords", "IX_IssuanceRecords_IdentifierSetHash_IssuedAtUtc", "IX_IssuanceRecords_AccountId");
    }

    [Fact]
    public async Task The_daily_renewal_evaluation_reads_the_records_whose_Renewal_Window_opened_with_an_index_seek()
    {
        // Every record but the newest three is before its window: the evaluation reads only those,
        // through the notice and the window, and finds a same-set successor by the set's index.
        await SeedAsync();

        await new IssuanceRecordStore(Context(), _database.Options())
            .RenewalCandidatesAsync(s_noon.AddYears(1).AddDays(-42).AddMinutes(-197), TestContext.Current.CancellationToken);

        await AssertSeeksAsync("IssuanceRecords", "IX_IssuanceRecords_RenewalNotice_RenewalWindowOpensAtUtc");
    }

    [Fact]
    public async Task The_daily_renewal_evaluation_settles_the_records_renewed_for_the_same_set_with_an_index_seek()
    {
        await SeedAsync();

        await new IssuanceRecordStore(Context(), _database.Options())
            .SettleRenewedAsync(s_noon.AddYears(1).AddDays(-42).AddMinutes(-197), IssuanceRecordStore.RenewalSettlementBatchSize, TestContext.Current.CancellationToken);

        XDocument plan = await AssertSeeksAsync("IssuanceRecords", "IX_IssuanceRecords_RenewalNotice_RenewalWindowOpensAtUtc");
        Assert.Contains("[IX_IssuanceRecords_IdentifierSetHash_IssuedAtUtc]", IndexesReached(plan, "IssuanceRecords"));
    }

    [Fact]
    public async Task The_daily_renewal_evaluation_settles_from_its_indexes_alone_without_a_lookup_into_the_table()
    {
        // The notice's index includes the Identifier set and the revocation, and the set's index
        // the revocation: deciding reads no row of the table, only updating does.
        await SeedAsync();

        await new IssuanceRecordStore(Context(), _database.Options())
            .SettleRenewedAsync(s_noon.AddYears(1).AddDays(-42).AddMinutes(-197), IssuanceRecordStore.RenewalSettlementBatchSize, TestContext.Current.CancellationToken);

        await AssertSeeksAsync("IssuanceRecords", covering: true, "IX_IssuanceRecords_RenewalNotice_RenewalWindowOpensAtUtc");
    }

    [Fact]
    public async Task A_settlement_batch_reads_the_Renewal_Window_of_its_last_record_from_the_notice_s_index_alone()
    {
        // The batch's boundary is read off the index on the renewal notice in its order, which
        // includes what deciding about a record asks, so that the read touches no row of the table.
        await SeedAsync();
        DateTime now = await RevokeTheDueAsync();

        await new IssuanceRecordStore(Context(), _database.Options())
            .SettleRenewedAsync(now, limit: 2, TestContext.Current.CancellationToken);

        await AssertSeeksAsync(
            _lastCommand.All.First(statement => statement.Text.StartsWith("SELECT", StringComparison.Ordinal)),
            "IssuanceRecords",
            covering: true,
            "IX_IssuanceRecords_RenewalNotice_RenewalWindowOpensAtUtc");
    }

    [Fact]
    public async Task A_settlement_batch_settles_up_to_the_Renewal_Window_of_its_last_record_with_an_index_seek()
    {
        await SeedAsync();
        DateTime now = await RevokeTheDueAsync();

        int settled = await new IssuanceRecordStore(Context(), _database.Options())
            .SettleRenewedAsync(now, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(2, settled);
        await AssertSeeksAsync("IssuanceRecords", "IX_IssuanceRecords_RenewalNotice_RenewalWindowOpensAtUtc");
    }

    [Fact]
    public async Task The_certificate_resource_finds_a_record_by_its_identifier_with_an_index_seek()
    {
        await SeedAsync();

        await new IssuanceRecordStore(Context(), _database.Options()).FindByIdAsync(RecordId(7), TestContext.Current.CancellationToken);

        await AssertSeeksAsync("IssuanceRecords", "PK_IssuanceRecords");
    }

    [Fact]
    public async Task An_Account_is_found_by_its_key_thumbprint_with_an_index_seek()
    {
        await SeedAsync();

        await new AccountStore(Context(), _database.Clock)
            .FindByThumbprintAsync(TestHashes.Base64Url("account-7"), TestContext.Current.CancellationToken);

        await AssertSeeksAsync("Accounts", "IX_Accounts_Thumbprint");
    }

    [Fact]
    public async Task A_new_Order_finds_the_reusable_Authorizations_of_all_its_Identifiers_within_the_index()
    {
        // The Account holds, for each of the Order's 100 Identifiers, one Authorization to reuse
        // and four it may not: expired, invalid, or about to expire. The lookup seeks the index
        // for all 100 values at once, passes over the four by the status and expiry in its key,
        // and reads the rows it returns from the index too: no key lookup into the table, which
        // would make SQL Server prefer a scan of the whole table. Other Accounts hold the rest.
        await SeedAsync();
        List<Identifier> identifiers = [.. Enumerable.Range(0, Order.MaximumIdentifiers)
            .Select(index => new Identifier(IdentifierType.Dns, $"host{index}.example.test"))];

        await using (AcmeDbContext context = _database.NewContext())
        {
            foreach (Identifier identifier in identifiers)
            {
                context.Authorizations.AddRange(
                    AuthorizationOf("account-7", identifier, AuthorizationStatus.Valid, s_noon.AddDays(20)),
                    AuthorizationOf("account-7", identifier, AuthorizationStatus.Valid, s_noon.AddDays(-20)),
                    AuthorizationOf("account-7", identifier, AuthorizationStatus.Valid, s_noon.AddHours(1)),
                    AuthorizationOf("account-7", identifier, AuthorizationStatus.Invalid, s_noon.AddDays(20)),
                    AuthorizationOf("account-7", identifier, AuthorizationStatus.Revoked, s_noon.AddDays(20)));
            }

            for (int account = 0; account < Records; account++)
            {
                if (account is not 7)
                {
                    context.Authorizations.AddRange(identifiers.Take(10).Select(identifier =>
                        AuthorizationOf("account-" + account, identifier, AuthorizationStatus.Valid, s_noon.AddDays(20))));
                }
            }

            await context.SaveChangesAsync(TestContext.Current.CancellationToken);
            await context.Database.ExecuteSqlRawAsync("UPDATE STATISTICS Authorizations;", TestContext.Current.CancellationToken);
        }

        IReadOnlyDictionary<Identifier, Authorization> reusable = await new AuthorizationStore(Context())
            .FindReusableAsync("account-7", identifiers, s_noon.AddDays(1), TestContext.Current.CancellationToken);

        const string index = "IX_Authorizations_AccountId_IdentifierValue_IdentifierType_Status_ExpiresAtUtc";
        XDocument plan = await AssertSeeksAsync("Authorizations", index);
        Assert.Equal(identifiers.Count, reusable.Count);
        Assert.Equal(identifiers.Count, RowsReadFrom(plan, index));
        Assert.Equal(["[" + index + "]"], IndexesReached(plan, "Authorizations"));
    }

    [Fact]
    public async Task A_page_of_an_Account_s_Orders_is_read_in_the_index_s_order_without_a_sort()
    {
        // A page after a cursor in the middle of the Account's thousand Orders seeks them from that
        // position in creation order, passes over the invalid ones in the index, and stops near
        // the page's end rather than reading the rest of them: no sort anywhere in the plan, not
        // even of the Authorizations read with the page (ADR 0089).
        await SeedOrdersAsync();

        Order middle = OrderOf("account-7", 500, minutes: 500, OrderStatus.Valid, authorizations: 0);
        OrdersPage page = await new OrderStore(Context(), _database.Options()).PageForAccountAsync(
            "account-7", s_noon, new OrdersPosition(middle.CreatedAtUtc, middle.Id), OrdersPageSize, TestContext.Current.CancellationToken);

        const string index = "IX_Orders_AccountId_CreatedAtUtc_Id";
        XDocument plan = await AssertSeeksAsync("Orders", index);
        Assert.Equal(OrdersPageSize, page.Orders.Count);
        Assert.Equal(OrderId("account-7", 501), page.Orders[0].Id);
        Assert.All(page.Orders, order => Assert.Equal(2, order.Authorizations.Count));
        Assert.DoesNotContain(plan.Descendants(s_showplan + "RelOp"), relOp => (string?)relOp.Attribute("PhysicalOp") == "Sort");
        Assert.InRange(RowsReadFrom(plan, index), OrdersPageSize + 1, 2 * OrdersPageSize);
    }

    [Fact]
    public async Task A_new_Order_finds_the_Account_s_Order_to_reuse_by_its_Identifier_set_with_an_index_seek()
    {
        // The index on the Account and the Identifier set stays beside the list's: on the list's
        // index, which leads with the Account too, the lookup would read every Order of the
        // Account to compare the hash, which it does not include.
        await SeedOrdersAsync();

        await new OrderStore(Context(), _database.Options()).FindReusableAsync(
            "account-7", TestHashes.LowercaseHex("account-7-set-500"), certificateTemplateOid: null, replaces: null, s_noon, TestContext.Current.CancellationToken);

        await AssertSeeksAsync("Orders", "IX_Orders_AccountId_IdentifierSetHash");
    }

    [Fact]
    public async Task A_nonce_is_consumed_with_an_index_seek()
    {
        await SeedAsync();

        await new NonceStore(Context(), _database.Clock).ConsumeAsync(RecordId(7), TestContext.Current.CancellationToken);

        await AssertSeeksAsync("Nonces", "PK_Nonces");
    }

    private static Authorization AuthorizationOf(string accountId, Identifier identifier, AuthorizationStatus status, DateTime expiresAtUtc) => new()
    {
        Id = Guid.NewGuid().ToString("N"),
        AccountId = accountId,
        IdentifierType = identifier.Type,
        IdentifierValue = identifier.Value,
        Status = status,
        CreatedAtUtc = expiresAtUtc - Authorization.ValidLifetime,
        ExpiresAtUtc = expiresAtUtc,
    };

    /// <summary>
    /// The Account's Order placed <paramref name="minutes"/> after the first of all Orders, with
    /// an identifier that sorts by <paramref name="index"/>, holding that many Authorizations of
    /// its own.
    /// </summary>
    private static Order OrderOf(string accountId, int index, int minutes, OrderStatus status, int authorizations) => new()
    {
        Id = OrderId(accountId, index),
        AccountId = accountId,
        IdentifierSetHash = TestHashes.LowercaseHex($"{accountId}-set-{index}"),
        Status = status,
        Authorizations = [.. Enumerable.Range(0, authorizations).Select(name =>
            AuthorizationOf(accountId, new Identifier(IdentifierType.Dns, $"host{index}-{name}.example.test"), AuthorizationStatus.Valid, s_noon.AddDays(20)))],
        CreatedAtUtc = s_noon.AddDays(-10).AddMinutes(minutes),
        ExpiresAtUtc = s_noon.AddDays(-3).AddMinutes(minutes),
    };

    private static string OrderId(string accountId, int index) => accountId + "-order-" + index.ToString("D5", System.Globalization.CultureInfo.InvariantCulture);

    private static string RecordId(int index) => index.ToString("x32", System.Globalization.CultureInfo.InvariantCulture);

    private static string Thumbprint(int index) => TestHashes.UppercaseHex("certificate-" + index);

    private static string KeyIdentifier(int index) => TestHashes.UppercaseHex("issuer-" + (index % 4))[..40];

    private static string SerialNumber(int index) => "1A" + TestHashes.UppercaseHex("serial-" + index)[..36];

    private AcmeDbContext Context()
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);
        options.AddInterceptors(_lastCommand);

        return new AcmeDbContext(options.Options);
    }

    /// <summary>
    /// Revokes the records whose Renewal Window opened by the moment it returns, the three
    /// earliest of the seeded ones, so that a settlement finds more due than a batch of two.
    /// </summary>
    private async Task<DateTime> RevokeTheDueAsync()
    {
        DateTime now = s_noon.AddYears(1).AddDays(-42).AddMinutes(-197);

        await using AcmeDbContext context = _database.NewContext();
        await context.IssuanceRecords
            .Where(record => record.RenewalWindowOpensAtUtc <= now)
            .ExecuteUpdateAsync(
                setters => setters
                    .SetProperty(record => record.RevokedAtUtc, s_noon)
                    .SetProperty(record => record.RevocationReason, RevocationReason.Superseded),
                TestContext.Current.CancellationToken);
        await context.Database.ExecuteSqlRawAsync("UPDATE STATISTICS IssuanceRecords;", TestContext.Current.CancellationToken);

        return now;
    }

    /// <summary>
    /// Enough rows that a scan costs more than a seek, so that the plan shows which one the
    /// statement allows: on a near-empty table SQL Server may scan whatever the parameter's type.
    /// </summary>
    private async Task SeedAsync()
    {
        Assert.SkipWhen(TestDatabaseConnection.SqlServer is null, "Set " + TestDatabaseConnection.SqlServerVariable + " to run against SQL Server.");

        await using AcmeDbContext context = _database.NewContext();

        for (int index = 0; index < Records; index++)
        {
            context.Accounts.Add(new Account
            {
                Id = "account-" + index,
                Thumbprint = TestHashes.Base64Url("account-" + index),
                PublicKey = "{}",
                CreatedAtUtc = s_noon,
                LastSeenAtUtc = s_noon,
            });
            context.Nonces.Add(new Domain.Nonces.Nonce { Value = RecordId(index), ExpiresAtUtc = s_noon.AddHours(1) });
            context.IssuanceRecords.Add(new IssuanceRecord
            {
                Id = RecordId(index),
                OrderId = "order-" + index,
                AccountId = "account-" + index,
                CertificationAuthorityName = "CONTOSO-ISSUING-CA",
                Identifiers = $"dns:host{index}.example.test",
                IdentifierSetHash = TestHashes.LowercaseHex("set-" + index),
                CertificateTemplateName = "AcmeWebServer",
                CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
                TemplateRevision = 1,
                TemplateOverlapPeriod = TimeSpan.FromDays(42),
                RenewalWindowOpensAtUtc = s_noon.AddYears(1).AddDays(-42).AddMinutes(-index),
                KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
                RsaKeySize = 0,
                RequestedExtendedKeyUsages = "",
                ProfileNamed = false,
                ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA",
                RequestId = index,
                SerialNumber = SerialNumber(index),
                IssuerKeyIdentifier = KeyIdentifier(index),
                CertificateThumbprint = Thumbprint(index),
                CsrHash = TestHashes.LowercaseHex("csr-" + index),
                IssuedAtUtc = s_noon.AddMinutes(-index),
                NotAfterUtc = s_noon.AddYears(1),
            });
        }

        await context.SaveChangesAsync(TestContext.Current.CancellationToken);
        await context.Database.ExecuteSqlRawAsync("UPDATE STATISTICS IssuanceRecords; UPDATE STATISTICS Accounts; UPDATE STATISTICS Nonces;", TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// <see cref="SeedAsync"/>'s rows and the Orders the Orders list reads. Account 7 has placed a
    /// thousand Orders over a thousand minutes, each holding two Authorizations, and a tenth of
    /// them are stored as invalid. The other Accounts have placed two hundred each over the same
    /// time, so that Account 7's Orders are a small share of a table too large to scan and sort
    /// for one page.
    /// </summary>
    private async Task SeedOrdersAsync()
    {
        await SeedAsync();

        await using AcmeDbContext context = _database.NewContext();

        for (int placed = 0; placed < 1000; placed++)
        {
            context.Orders.Add(OrderOf("account-7", placed, minutes: placed, placed % 10 is 3 ? OrderStatus.Invalid : OrderStatus.Valid, authorizations: 2));
        }

        for (int account = 0; account < Records; account++)
        {
            if (account is not 7)
            {
                for (int placed = 0; placed < 200; placed++)
                {
                    context.Orders.Add(OrderOf("account-" + account, placed, minutes: placed * 5, OrderStatus.Valid, authorizations: 0));
                }
            }
        }

        await context.SaveChangesAsync(TestContext.Current.CancellationToken);
        await context.Database.ExecuteSqlRawAsync("UPDATE STATISTICS Orders; UPDATE STATISTICS OrderAuthorizations; UPDATE STATISTICS Authorizations;", TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// Runs the statement the store sent last again, with its parameters as sent, and reads the plan
    /// SQL Server executed it with (<c>STATISTICS XML</c>, which unlike an estimated plan also covers
    /// the parameterized statement inside <c>sp_executesql</c>). Asserts that the table is reached
    /// through a seek on one of the indexes and scanned nowhere.
    /// </summary>
    private Task<XDocument> AssertSeeksAsync(string table, params string[] indexes) => AssertSeeksAsync(table, covering: false, indexes);

    /// <summary>
    /// As <see cref="AssertSeeksAsync(string, string[])"/>, and with <paramref name="covering"/>
    /// also that no row is looked up in the table from an index that lacks a column the statement asks for.
    /// </summary>
    private Task<XDocument> AssertSeeksAsync(string table, bool covering, params string[] indexes) =>
        AssertSeeksAsync(_lastCommand.Captured!.Value, table, covering, indexes);

    /// <summary>As <see cref="AssertSeeksAsync(string, bool, string[])"/>, for one statement of those the store sent.</summary>
    private async Task<XDocument> AssertSeeksAsync((string Text, SqlParameter[] Parameters) sent, string table, bool covering, params string[] indexes)
    {
        (string text, SqlParameter[] parameters) = sent;

        await using SqlConnection connection = new(Context().Database.GetConnectionString());
        await connection.OpenAsync(TestContext.Current.CancellationToken);

        await using (SqlCommand on = new("SET STATISTICS XML ON", connection))
        {
            await on.ExecuteNonQueryAsync(TestContext.Current.CancellationToken);
        }

        await using SqlCommand statement = new(text, connection);
        statement.Parameters.AddRange(parameters);
        string? plan = null;

        await using (SqlDataReader reader = await statement.ExecuteReaderAsync(TestContext.Current.CancellationToken))
        {
            do
            {
                while (await reader.ReadAsync(TestContext.Current.CancellationToken))
                {
                    if (reader.FieldCount is 1 && reader.GetName(0) == "Microsoft SQL Server 2005 XML Showplan")
                    {
                        plan = reader.GetString(0);
                    }
                }
            }
            while (await reader.NextResultAsync(TestContext.Current.CancellationToken));
        }

        var executed = XDocument.Parse(plan!);
        var accesses = executed
            .Descendants(s_showplan + "RelOp")
            .SelectMany(relOp => relOp.Elements().SelectMany(operation => operation.Elements(s_showplan + "Object"))
                .Where(target => target.Parent!.Parent == relOp)
                .Select(target => new
                {
                    Operation = (string)relOp.Attribute("PhysicalOp")!,
                    Table = (string?)target.Attribute("Table"),
                    Index = (string?)target.Attribute("Index"),
                    Lookup = (bool?)target.Parent!.Attribute("Lookup") ?? false,
                }))
            .Where(access => access.Table == "[" + table + "]")
            .ToList();

        Assert.Contains(accesses, access => access.Operation.EndsWith("Seek", StringComparison.Ordinal) && indexes.Any(index => access.Index == "[" + index + "]"));
        Assert.DoesNotContain(accesses, access => access.Operation.EndsWith("Scan", StringComparison.Ordinal));

        if (covering)
        {
            Assert.DoesNotContain(accesses, access => access.Lookup || access.Operation is "RID Lookup");
        }

        return executed;
    }

    /// <summary>Every index through which the executed plan reached the table, a key lookup included.</summary>
    private static IEnumerable<string?> IndexesReached(XDocument plan, string table) =>
        plan.Descendants(s_showplan + "Object")
            .Where(target => (string?)target.Attribute("Table") == "[" + table + "]")
            .Select(target => (string?)target.Attribute("Index"))
            .Distinct();

    /// <summary>The rows the executed plan took from the index, over all threads and all its operators.</summary>
    private static long RowsReadFrom(XDocument plan, string index) =>
        plan.Descendants(s_showplan + "RelOp")
            .Where(relOp => relOp.Elements().SelectMany(operation => operation.Elements(s_showplan + "Object"))
                .Any(target => target.Parent!.Parent == relOp && (string?)target.Attribute("Index") == "[" + index + "]"))
            .SelectMany(relOp => relOp.Elements(s_showplan + "RunTimeInformation").Elements(s_showplan + "RunTimeCountersPerThread"))
            .Sum(counters => (long)counters.Attribute("ActualRows")!);

    /// <summary>The statement a context sent last, with copies of its parameters, which the command disposes of.</summary>
    private sealed class LastCommand : DbCommandInterceptor
    {
        public (string Text, SqlParameter[] Parameters)? Captured => All.Count is 0 ? null : All[^1];

        /// <summary>Every statement the context sent, in order.</summary>
        public List<(string Text, SqlParameter[] Parameters)> All { get; } = [];

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            Capture(command);

            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            Capture(command);

            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }

        private void Capture(DbCommand command) => All.Add((
            command.CommandText,
            [.. command.Parameters.Cast<SqlParameter>().Select(parameter => new SqlParameter(parameter.ParameterName, parameter.SqlDbType, parameter.Size)
            {
                Value = parameter.Value,
                Precision = parameter.Precision,
                Scale = parameter.Scale,
            })]));
    }
}
