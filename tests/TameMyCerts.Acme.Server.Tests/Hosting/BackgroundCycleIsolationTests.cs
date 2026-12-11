using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Hosting;

/// <summary>
/// One broken sweep must not stop Validation: a work unit whose save fails leaves nothing behind
/// for the next unit to write, because each unit works on a database context of its own.
/// </summary>
public sealed class BackgroundCycleIsolationTests
{
    private const string FailingAccountId = "failing-account";
    private const string HealthyAccountId = "healthy-account";

    [Fact]
    public async Task A_save_that_fails_in_one_work_unit_is_not_retried_by_the_next()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        FailingSave failingSave = new();
        using AcmeServerHarness harness = new();
        await using WebApplicationFactoryOf factory = new(harness, failingSave);
        await factory.SeedAsync(cancellation);

        BackgroundCycleReport report;
        await using (AsyncServiceScope scope = factory.Services.CreateAsyncScope())
        {
            report = await scope.ServiceProvider.GetRequiredService<IBackgroundCycle>().RunOnceAsync(cancellation);
        }

        Assert.False(report.Outcomes[0].Succeeded);
        Assert.True(report.Outcomes[1].Succeeded, report.Outcomes[1].Failure);

        await using AsyncServiceScope check = factory.Services.CreateAsyncScope();
        AcmeDbContext database = check.ServiceProvider.GetRequiredService<AcmeDbContext>();
        Assert.Equal(AccountStatus.Valid, (await database.Accounts.SingleAsync(account => account.Id == FailingAccountId, cancellation)).Status);
        Assert.Equal(AccountStatus.Deactivated, (await database.Accounts.SingleAsync(account => account.Id == HealthyAccountId, cancellation)).Status);
    }

    private sealed class WebApplicationFactoryOf : IAsyncDisposable
    {
        private readonly Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> _factory;

        public WebApplicationFactoryOf(AcmeServerHarness harness, FailingSave failingSave) =>
            _factory = harness.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            {
                services.AddSingleton(failingSave);
                services.ConfigureDbContext<AcmeDbContext>(options => options.AddInterceptors(failingSave));
                services.Insert(0, ServiceDescriptor.Scoped<IBackgroundWorkUnit, BreakingWorkUnit>());
                services.Insert(1, ServiceDescriptor.Scoped<IBackgroundWorkUnit, HealthyWorkUnit>());
            }));

        public IServiceProvider Services => _factory.Services;

        public async Task SeedAsync(CancellationToken cancellationToken)
        {
            await using AsyncServiceScope scope = Services.CreateAsyncScope();
            AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
            database.Accounts.AddRange(NewAccount(FailingAccountId), NewAccount(HealthyAccountId));
            await database.SaveChangesAsync(cancellationToken);
        }

        public ValueTask DisposeAsync() => _factory.DisposeAsync();

        private static Account NewAccount(string id) => new()
        {
            Id = id,
            Thumbprint = TestHashes.Base64Url(id),
            PublicKey = "{}",
            CreatedAtUtc = new DateTime(2026, 3, 1, 0, 0, 0, DateTimeKind.Utc),
            LastSeenAtUtc = new DateTime(2026, 3, 1, 0, 0, 0, DateTimeKind.Utc),
        };
    }

    /// <summary>Fails the next save once, the way a deadlock victim or a command timeout does.</summary>
    private sealed class FailingSave : SaveChangesInterceptor
    {
        public bool Armed { get; set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (!Armed)
            {
                return ValueTask.FromResult(result);
            }

            Armed = false;

            throw new TimeoutException("The command timed out.");
        }
    }

    private sealed class BreakingWorkUnit(AcmeDbContext database, FailingSave failingSave) : IBackgroundWorkUnit
    {
        public string Name => "breaking";

        public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
        {
            Account account = await database.Accounts.SingleAsync(candidate => candidate.Id == FailingAccountId, cancellationToken);
            account.Status = AccountStatus.Deactivated;
            failingSave.Armed = true;
            await database.SaveChangesAsync(cancellationToken);

            return BackgroundWorkUnitRun.Ran;
        }
    }

    private sealed class HealthyWorkUnit(AcmeDbContext database) : IBackgroundWorkUnit
    {
        public string Name => "healthy";

        public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
        {
            Account account = await database.Accounts.SingleAsync(candidate => candidate.Id == HealthyAccountId, cancellationToken);
            account.Status = AccountStatus.Deactivated;
            await database.SaveChangesAsync(cancellationToken);

            return BackgroundWorkUnitRun.Ran;
        }
    }
}
