#:project ../../src/TameMyCerts.Acme.Persistence/TameMyCerts.Acme.Persistence.csproj
#:property TargetFramework=net10.0-windows
#:property PublishAot=false
// Directory.Build.props turns Native AOT off inside the tree. A copy of this file run from outside
// it would otherwise get a file-based program's default, Native AOT, under which EF Core refuses to
// build its model at run time ("Model building is not supported when publishing with NativeAOT").

// Seeds a database through the ACME Server's own stores with Issuance Records of a typical shape,
// and the Accounts, Orders, Authorizations and Challenges they imply, then reports what each row
// costs on disk, row and indexes together. Run by build/Measure-DatabaseFootprint.ps1, which says
// what the figures are for; the first argument is a connection string to the server, whose
// database name is ignored.
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Renewal;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Schema;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Persistence.Stores;

const int accountCount = 1_000;
const int challengesPerAuthorization = 3;
const int batchSize = 100;
string[] challengeTypes = ["http-01", "dns-01", "tls-alpn-01"];

string server = args[0];
int recordCount = args.Length > 1 ? int.Parse(args[1], CultureInfo.InvariantCulture) : 10_000;
string master = new SqlConnectionStringBuilder(server) { InitialCatalog = "master" }.ConnectionString;
CancellationToken none = CancellationToken.None;

// Twice: once as an Issuance Record stands while its chain is cached, and once as it stands for the
// rest of its life, after the cache sweep. Each in a database of its own, filled the same way, so
// that the pages compare.
foreach (bool chainCached in new[] { true, false })
{
    string databaseName = "TameMyCertsAcmeFootprint_" + Guid.NewGuid().ToString("N");
    string connectionString = new SqlConnectionStringBuilder(server) { InitialCatalog = databaseName }.ConnectionString;

    DbContextOptions<AcmeDbContext> options = new DbContextOptionsBuilder<AcmeDbContext>()
        .UseSqlServer(connectionString)
        .Options;

    await SqlServerDatabaseProvisioner.CreateDatabaseAsync(master, databaseName, none);

    try
    {
        await using (AcmeDbContext schema = new(options))
        {
            await DatabaseSchema.ApplyAsync(schema, none);
        }

        // A two-tier hierarchy: a self-signed root, which is never delivered, and an issuing
        // Certification Authority below it, which is the one Chain Certificate of every chain.
        using var rootKey = RSA.Create(4096);
        using var issuingKey = RSA.Create(2048);
        using var subjectKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        CertificateRequest rootRequest = new("CN=Footprint Root CA, O=TameMyCerts", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddYears(-1), now.AddYears(20));

        CertificateRequest issuingRequest = new("CN=Footprint Issuing CA, O=TameMyCerts", issuingKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        issuingRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        issuingRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(issuingRequest.PublicKey, false));
        issuingRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, true, false));
        using X509Certificate2 issuingPublic = issuingRequest.Create(root, now.AddYears(-1), now.AddYears(10), [0x01, 0x02]);
        using X509Certificate2 issuing = issuingPublic.CopyWithPrivateKey(issuingKey);

        List<Account> accounts = [];

        await using (AcmeDbContext context = new(options))
        {
            AccountStore store = new(context, TimeProvider.System);

            for (int index = 0; index < accountCount; index++)
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                ECParameters parameters = key.ExportParameters(false);
                using var jwk = JsonDocument.Parse(JsonSerializer.Serialize(new Dictionary<string, string>
                {
                    ["kty"] = "EC",
                    ["crv"] = "P-256",
                    ["x"] = Base64Url(parameters.Q.X!),
                    ["y"] = Base64Url(parameters.Q.Y!),
                }));
                AccountKey accountKey = AccountKey.Parse(jwk.RootElement).Key!;

                accounts.Add((await store.CreateAsync(accountKey, true, none)).Account);
            }
        }

        for (int start = 0; start < recordCount; start += batchSize)
        {
            await using AcmeDbContext context = new(options);
            OrderStore orders = new(context, options);
            IssuanceRecordStore records = new(context, options);
            ChainCertificateStore chainCertificates = new(context, options);

            for (int index = start; index < Math.Min(start + batchSize, recordCount); index++)
            {
                Account account = accounts[index % accountCount];
                // A second apart, as a real deployment's rows are: the swept tables are clustered on
                // when their rows were created, and equal keys would cost each row a uniquifier.
                DateTime placedAt = now.UtcDateTime.AddSeconds(index);
                Identifier[] identifiers =
                [
                    new(IdentifierType.Dns, $"host{index:D6}.example.com"),
                    new(IdentifierType.Dns, $"www.host{index:D6}.example.com"),
                ];

                Order order = new()
                {
                    Id = OpaqueIdentifier.New(),
                    AccountId = account.Id,
                    IdentifierSetHash = Identifier.SetHash(identifiers),
                    CertificateTemplateName = "WebServerAcme",
                    CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.7638725.1342853.10964327.12399806.7364470.152.11834396.9826581",
                    CreatedAtUtc = placedAt,
                    ExpiresAtUtc = placedAt + Order.Lifetime,
                };

                foreach (Identifier identifier in identifiers)
                {
                    Authorization authorization = new()
                    {
                        Id = OpaqueIdentifier.New(),
                        AccountId = account.Id,
                        IdentifierType = identifier.Type,
                        IdentifierValue = identifier.Value,
                        CreatedAtUtc = placedAt,
                        ExpiresAtUtc = placedAt + Authorization.ValidLifetime,
                        Status = AuthorizationStatus.Valid,
                    };

                    for (int challenge = 0; challenge < challengesPerAuthorization; challenge++)
                    {
                        Challenge added = new()
                        {
                            Id = OpaqueIdentifier.New(),
                            AuthorizationId = authorization.Id,
                            Type = challengeTypes[challenge],
                            Token = Challenge.NewToken(),
                            CreatedAtUtc = placedAt,
                        };

                        if (challenge is 0)
                        {
                            added.Succeed(placedAt);
                        }

                        authorization.Challenges.Add(added);
                    }

                    order.Authorizations.Add(authorization);
                }

                await orders.AddAsync(order, none);

                using IssuedCertificate issued = Issue(issuing, root, subjectKey, identifiers, now);
                byte[] csr = RandomNumberGenerator.GetBytes(900);
                string csrHash = Convert.ToHexStringLower(SHA256.HashData(csr));
                order.BeginSubmission(csrHash, "Footprint Issuing CA", placedAt);

                IssuanceRecord record = new()
                {
                    Id = OpaqueIdentifier.New(),
                    OrderId = order.Id,
                    AccountId = account.Id,
                    Identifiers = Identifier.Join(identifiers),
                    IdentifierSetHash = Identifier.SetHash(identifiers),
                    CertificationAuthorityName = "Footprint Issuing CA",
                    CertificateTemplateName = order.CertificateTemplateName!,
                    CertificateTemplateOid = order.CertificateTemplateOid!,
                    TemplateRevision = 100,
                    TemplateOverlapPeriod = TimeSpan.FromDays(42),
                    RenewalWindowOpensAtUtc = RenewalWindow.ScheduledStart(placedAt, issued.NotAfterUtc, TimeSpan.FromDays(42)),
                    KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
                    RsaKeySize = 0,
                    RequestedExtendedKeyUsages = "",
                    ProfileNamed = false,
                    ConfigurationString = "ca01.corp.example.test\\Footprint Issuing CA",
                    RequestId = 10_000 + index,
                    SerialNumber = issued.SerialNumber,
                    IssuerKeyIdentifier = issued.IssuerKeyIdentifier,
                    CertificateThumbprint = issued.Thumbprint,
                    CsrHash = csrHash,
                    IssuedAtUtc = placedAt,
                    NotAfterUtc = issued.NotAfterUtc,
                };

                await chainCertificates.AddIfAbsentAsync(issued.ChainCertificates, none);
                records.Add(record);

                if (chainCached)
                {
                    records.Add(CachedChain.Of(record, issued.Certificate.RawData, issued.ChainCertificates, TimeSpan.FromDays(7)));
                }

                order.Issue(record.Id);
            }

            await orders.SaveAsync(none);
        }

        // A nonce for every record: the table holds an hour of them, however many that is.
        await using (AcmeDbContext context = new(options))
        {
            NonceStore nonces = new(context, TimeProvider.System);

            for (int index = 0; index < recordCount; index++)
            {
                await nonces.IssueAsync(none);
            }
        }

        await using SqlConnection connection = new(connectionString);
        await connection.OpenAsync(none);
        await using SqlCommand measure = connection.CreateCommand();

        // Every allocation unit of every index of the table, the heap or clustered index included,
        // with its in-row, row-overflow and LOB pages: what the table takes on disk, by row.
        measure.CommandText = """
            SELECT t.name,
                   (SELECT SUM(p.rows) FROM sys.partitions p WHERE p.object_id = t.object_id AND p.index_id IN (0, 1)),
                   SUM(s.page_count)
            FROM sys.tables t
            CROSS APPLY sys.dm_db_index_physical_stats(DB_ID(), t.object_id, NULL, NULL, 'DETAILED') s
            WHERE t.name <> '__EFMigrationsHistory'
            GROUP BY t.name, t.object_id
            ORDER BY t.name
            """;

        Console.WriteLine(chainCached ? "With every chain still cached:" : "After the cache sweep, no chain cached:");
        Console.WriteLine($"{"Table",-20} {"Rows",10} {"Pages",8} {"Bytes per row",14}");

        await using SqlDataReader reader = await measure.ExecuteReaderAsync(none);

        while (await reader.ReadAsync(none))
        {
            string table = reader.GetString(0);
            long rows = reader.GetInt64(1);
            long pages = reader.GetInt64(2);
            string perRow = rows is 0 ? "-" : (pages * 8192 / rows).ToString(CultureInfo.InvariantCulture);

            Console.WriteLine($"{table,-20} {rows,10} {pages,8} {perRow,14}");
        }

        await reader.CloseAsync();

        // Where the pages go: the leaf level of each index and allocation unit, with how big its
        // records are on average and how full its pages are.
        measure.CommandText = """
            SELECT t.name, COALESCE(i.name, 'heap'), s.alloc_unit_type_desc, s.page_count,
                   CAST(s.avg_record_size_in_bytes AS int), CAST(s.avg_page_space_used_in_percent AS int)
            FROM sys.tables t
            CROSS APPLY sys.dm_db_index_physical_stats(DB_ID(), t.object_id, NULL, NULL, 'DETAILED') s
            JOIN sys.indexes i ON i.object_id = t.object_id AND i.index_id = s.index_id
            WHERE t.name <> '__EFMigrationsHistory' AND s.index_level = 0 AND s.page_count > 0
            ORDER BY t.name, s.index_id, s.alloc_unit_type_desc
            """;

        Console.WriteLine();
        Console.WriteLine($"{"Table",-20} {"Index",-56} {"Unit",-12} {"Pages",8} {"Record",7} {"Full %",7}");

        await using SqlDataReader detail = await measure.ExecuteReaderAsync(none);

        while (await detail.ReadAsync(none))
        {
            Console.WriteLine(
                $"{detail.GetString(0),-20} {detail.GetString(1),-56} {detail.GetString(2),-12} " +
                $"{detail.GetInt64(3),8} {detail.GetInt32(4),7} {detail.GetInt32(5),7}");
        }

        // The daily evaluation of certificates not renewed (ADR 0009), once, on the database whose
        // chains the sweep has emptied: what it reads on the day before any Renewal Window opens,
        // which is every day for most records, and on the day every record is overdue at once,
        // which is its worst case.
        if (!chainCached)
        {
            DateTime firstNotAfter = now.UtcDateTime.AddYears(1);

            Console.WriteLine();
            Console.WriteLine($"{"Renewal evaluation",-34} {"Statement",-28} {"Rows",8} {"Logical reads",14} {"ms",6}");
            await MeasureRenewalEvaluationAsync(connectionString, "before any window opens", now.UtcDateTime.AddDays(1));
            await MeasureRenewalEvaluationAsync(connectionString, "every record overdue", firstNotAfter.AddDays(-30));
        }
    }
    finally
    {
        SqlConnection.ClearAllPools();
        await SqlServerDatabaseProvisioner.ExecuteAsync(
            master,
            [$"ALTER DATABASE [{databaseName}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE", $"DROP DATABASE [{databaseName}]"],
            none);
    }

    Console.WriteLine();
}

// Runs the three reads of one evaluation at the given moment through the store, as the work unit
// does, and reports for each how many pages SQL Server read for it (the session's logical reads)
// and how long it took. Nothing is moved, so that both moments measure the same table.
static async Task MeasureRenewalEvaluationAsync(string connectionString, string label, DateTime evaluatedAt)
{
    CancellationToken none = CancellationToken.None;
    await using SqlConnection connection = new(connectionString);
    await connection.OpenAsync(none);
    DbContextOptions<AcmeDbContext> options = new DbContextOptionsBuilder<AcmeDbContext>().UseSqlServer(connection).Options;
    await using AcmeDbContext context = new(options);
    IssuanceRecordStore store = new(context, options);

    // What the session has read so far, as SQL Server counts it once each request completes.
    async Task<long> SessionReadsAsync()
    {
        await using SqlCommand count = new(
            "SELECT logical_reads FROM sys.dm_exec_sessions WHERE session_id = @@SPID",
            connection,
            (SqlTransaction)context.Database.CurrentTransaction!.GetDbTransaction());

        return Convert.ToInt64(await count.ExecuteScalarAsync(none), CultureInfo.InvariantCulture);
    }

    async Task<T> MeasureAsync<T>(string statement, Func<Task<T>> run, Func<T, long> rows)
    {
        long before = await SessionReadsAsync();
        var watch = System.Diagnostics.Stopwatch.StartNew();
        T result = await run();
        watch.Stop();
        long reads = await SessionReadsAsync() - before;
        Console.WriteLine($"{label,-34} {statement,-28} {rows(result),8} {reads,14} {watch.ElapsedMilliseconds,6}");

        return result;
    }

    // In a transaction rolled back afterwards, so that settling changes nothing for the next moment.
    await using IDbContextTransaction transaction = await context.Database.BeginTransactionAsync(none);

    // Once unmeasured, so that compiling the plans and creating the statistics the first statements
    // after the seeding trigger are not counted as what an evaluation reads every day.
    await store.SettleRenewedAsync(evaluatedAt, IssuanceRecordStore.RenewalSettlementBatchSize, none);
    await store.RenewalCandidatesAsync(evaluatedAt, none);
    await MeasureAsync("settle same-set renewals", () => store.SettleRenewedAsync(evaluatedAt, IssuanceRecordStore.RenewalSettlementBatchSize, none), settled => settled);
    IReadOnlyList<RenewalCandidate> candidates = await MeasureAsync("read candidates", () => store.RenewalCandidatesAsync(evaluatedAt, none), read => read.Count);

    if (candidates.Count > 0)
    {
        DateTime earliest = candidates.Min(candidate => candidate.IssuedAtUtc);
        await MeasureAsync(
            "read later certificates",
            async () =>
            {
                long count = 0;

                await foreach (IssuedIdentifiers _ in store.UnrevokedIssuedAfterAsync(earliest).WithCancellation(none))
                {
                    count++;
                }

                return count;
            },
            count => count);
    }

    await transaction.RollbackAsync(none);
}

static string Base64Url(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

// An end-entity certificate of the shape a web server template issues: two DNS names, server
// authentication, a key identifier each way and a 19-byte serial number, as AD CS assigns them.
static IssuedCertificate Issue(X509Certificate2 issuing, X509Certificate2 root, RSA subjectKey, Identifier[] identifiers, DateTimeOffset now)
{
    CertificateRequest request = new($"CN={identifiers[0].Value}", subjectKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    SubjectAlternativeNameBuilder names = new();

    foreach (Identifier identifier in identifiers)
    {
        names.AddDnsName(identifier.Value);
    }

    request.CertificateExtensions.Add(names.Build());
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
    request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
    request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuing, true, false));

    byte[] serial = RandomNumberGenerator.GetBytes(19);
    serial[0] = (byte)((serial[0] & 0x7F) | 0x10);

    using X509Certificate2 certificate = request.Create(issuing, now.AddMinutes(-10), now.AddYears(1), serial);

    return IssuedCertificate.Load(certificate.RawData, [issuing.RawData, root.RawData]);
}
