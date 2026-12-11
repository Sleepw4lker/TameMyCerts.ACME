using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.RateLimiting;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// A save of the settings file that is not valid JSON keeps the file's last good reading in force
/// and is reported like a rejected section (ADR 0059), rather than emptying the file's layer with
/// nothing heard until the next start fails.
/// </summary>
public sealed class SettingsFileReloadTests
{
    private const string Good = """{ "Acme": { "RateLimiting": { "NewAccount": { "PermitLimit": 3 } } } }""";

    private const string Malformed = """{ "Acme": { "RateLimiting": { "NewAccount": { "PermitLimit": 4 } } }""";

    private const string Corrected = """{ "Acme": { "RateLimiting": { "NewAccount": { "PermitLimit": 5 } } } }""";

    private static int PermitLimit(AcmeServerHarness harness) =>
        harness.Services.GetRequiredService<IOptionsMonitor<RateLimitingOptions>>().CurrentValue.NewAccount.PermitLimit;

    [Fact]
    public async Task A_save_that_is_not_valid_JSON_keeps_the_files_values_rebinds_nothing_and_is_reported_three_ways()
    {
        // Before this, the framework emptied the file's data, threw on the watcher's thread and
        // said nothing: no Diagnostic Log Error, no 4003, and readiness stayed healthy.
        using SettingsFileOnDisk file = new(Good);
        using AcmeServerHarness harness = new AcmeServerHarness().WithSettingsFile(file);
        using HttpClient client = harness.CreateClient();
        Assert.Equal(3, PermitLimit(harness));

        file.Save(Malformed);

        Assert.Equal(3, PermitLimit(harness));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.ConfigurationReloaded));
        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal(SettingsFileOnDisk.Name, rejected.Field(AuditFieldNames.Section));
        Assert.StartsWith(
            "appsettings.Production.json is not valid JSON, so none of it was applied and its previous contents stay in force: ",
            rejected.Field(AuditFieldNames.Failures));
        Assert.EndsWith("There is an open JSON object or array that should be closed. LineNumber: 0 | BytePositionInLine: 68.", rejected.Field(AuditFieldNames.Failures));
        Assert.Single(
            harness.Log.Entries,
            entry => entry.Level == LogLevel.Error && entry.Message.Contains("section appsettings.Production.json was rejected", StringComparison.Ordinal));
        AcmeResponse degraded = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.Contains(""""configuration":{"status":"degraded","rejected":[{"section":"appsettings.Production.json","""", degraded.Body);
    }

    [Fact]
    public async Task A_following_good_save_clears_the_rejection_and_applies_its_values()
    {
        using SettingsFileOnDisk file = new(Good);
        using AcmeServerHarness harness = new AcmeServerHarness().WithSettingsFile(file);
        using HttpClient client = harness.CreateClient();

        file.Save(Malformed);
        file.Save(Corrected);

        Assert.Equal(5, PermitLimit(harness));
        AuditEvent reloaded = harness.AuditSink.One(AuditEvents.ConfigurationReloaded);
        Assert.Equal("Acme:RateLimiting:NewAccount:PermitLimit: '3' -> '5'", reloaded.Field(AuditFieldNames.Changes));
        AcmeResponse healthy = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.Contains(""""configuration":{"status":"healthy"}"""", healthy.Body);
    }

    [Fact]
    public void A_malformed_file_keeps_its_values_when_another_source_reloads()
    {
        // Before this, the emptied layer was what the next reload of any source bound from, so
        // the deployment's values fell back to the shipped defaults (10) with no rejection.
        using SettingsFileOnDisk file = new(Good);
        using AcmeServerHarness harness = new AcmeServerHarness().WithSettingsFile(file);
        using HttpClient client = harness.CreateClient();

        file.Save(Malformed);
        harness.ReloadConfiguration("Acme:Health:AuditChannelMinimumRetention", "1.00:00:00");

        Assert.Equal(3, PermitLimit(harness));
        Assert.Single(harness.AuditSink.Of(AuditEvents.ConfigurationReloadRejected));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_settings_file_deleted_while_running_keeps_its_values_and_is_reported_three_ways(bool optional)
    {
        // Before this, an optional file that was gone was read as empty and reloaded: every
        // section rebound to its code defaults, which pass validation, and nothing was reported.
        using SettingsFileOnDisk file = new(Good, optional);
        using AcmeServerHarness harness = new AcmeServerHarness().WithSettingsFile(file);
        using HttpClient client = harness.CreateClient();

        file.Delete();
        file.Changed();

        Assert.Equal(3, PermitLimit(harness));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.ConfigurationReloaded));
        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal(SettingsFileOnDisk.Name, rejected.Field(AuditFieldNames.Section));
        Assert.Equal(
            "appsettings.Production.json was not found, so none of it was applied and its previous contents stay in force; a settings file deleted on purpose takes effect at the next start.",
            rejected.Field(AuditFieldNames.Failures));
        Assert.Single(
            harness.Log.Entries,
            entry => entry.Level == LogLevel.Error && entry.Message.Contains("section appsettings.Production.json was rejected", StringComparison.Ordinal));
        AcmeResponse degraded = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.Contains(""""configuration":{"status":"degraded","rejected":[{"section":"appsettings.Production.json","""", degraded.Body);
    }

    [Fact]
    public async Task A_settings_file_back_after_a_deletion_applies_its_values_and_clears_the_rejection()
    {
        // What a save by delete-and-rename looks like to the watcher.
        using SettingsFileOnDisk file = new(Good, optional: true);
        using AcmeServerHarness harness = new AcmeServerHarness().WithSettingsFile(file);
        using HttpClient client = harness.CreateClient();

        file.Delete();
        file.Save(Corrected);

        Assert.Equal(5, PermitLimit(harness));
        AuditEvent reloaded = harness.AuditSink.One(AuditEvents.ConfigurationReloaded);
        Assert.Equal("Acme:RateLimiting:NewAccount:PermitLimit: '3' -> '5'", reloaded.Field(AuditFieldNames.Changes));
        AcmeResponse healthy = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.Contains(""""configuration":{"status":"healthy"}"""", healthy.Body);
    }

    [Fact]
    public void A_deleted_settings_file_keeps_its_values_when_another_source_reloads()
    {
        // Before this, the file's layer was empty after the deletion, so the next reload of any
        // source bound the shipped default (10).
        using SettingsFileOnDisk file = new(Good, optional: true);
        using AcmeServerHarness harness = new AcmeServerHarness().WithSettingsFile(file);
        using HttpClient client = harness.CreateClient();

        file.Delete();
        harness.ReloadConfiguration("Acme:Health:AuditChannelMinimumRetention", "1.00:00:00");

        Assert.Equal(3, PermitLimit(harness));
        Assert.Single(harness.AuditSink.Of(AuditEvents.ConfigurationReloadRejected));
    }

    [Fact]
    public async Task An_optional_file_absent_since_the_start_is_not_reported_on_a_reload_and_applies_once_it_is_saved()
    {
        // What the host's appsettings.{Environment}.json is where the environment has none: absent
        // at the start, read as empty then, so still absent is no change.
        using SettingsFileOnDisk file = new(Good, optional: true);
        file.Delete();
        using AcmeServerHarness harness = new AcmeServerHarness().WithSettingsFile(file);
        using HttpClient client = harness.CreateClient();

        harness.ReloadConfiguration("Acme:Health:AuditChannelMinimumRetention", "1.00:00:00");
        file.Changed();

        Assert.Equal(10, PermitLimit(harness));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.ConfigurationReloadRejected));
        AcmeResponse healthy = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.Contains(""""configuration":{"status":"healthy"}"""", healthy.Body);

        file.Save(Good);

        Assert.Equal(3, PermitLimit(harness));
    }

    [Fact]
    public async Task A_save_held_open_by_its_writer_keeps_the_files_values_and_is_reported()
    {
        // Before this, the sharing violation escaped from the watcher's callback, unheard.
        using SettingsFileOnDisk file = new(Good, optional: true);
        using AcmeServerHarness harness = new AcmeServerHarness().WithSettingsFile(file);
        using HttpClient client = harness.CreateClient();

        using (file.HoldOpen(Corrected))
        {
            Assert.Equal(3, PermitLimit(harness));
            Assert.Empty(harness.AuditSink.Of(AuditEvents.ConfigurationReloaded));
            AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
            Assert.Equal(SettingsFileOnDisk.Name, rejected.Field(AuditFieldNames.Section));
            Assert.StartsWith(
                "appsettings.Production.json could not be read, so none of it was applied and its previous contents stay in force; save the file again once the program writing it has closed it: ",
                rejected.Field(AuditFieldNames.Failures));
            AcmeResponse degraded = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
            Assert.Contains(""""configuration":{"status":"degraded","rejected":[{"section":"appsettings.Production.json","""", degraded.Body);
        }

        file.Changed();

        Assert.Equal(5, PermitLimit(harness));
        AuditEvent reloaded = harness.AuditSink.One(AuditEvents.ConfigurationReloaded);
        Assert.Equal("Acme:RateLimiting:NewAccount:PermitLimit: '3' -> '5'", reloaded.Field(AuditFieldNames.Changes));
    }

    [Fact]
    public async Task A_settings_file_the_process_may_not_read_keeps_its_values_and_is_reported()
    {
        using SettingsFileOnDisk file = new(Good, optional: true);
        using AcmeServerHarness harness = new AcmeServerHarness().WithSettingsFile(file);
        using HttpClient client = harness.CreateClient();

        using (file.DenyRead())
        {
            Assert.Equal(3, PermitLimit(harness));
            AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
            Assert.Equal(SettingsFileOnDisk.Name, rejected.Field(AuditFieldNames.Section));
            Assert.StartsWith(
                "appsettings.Production.json could not be read, so none of it was applied and its previous contents stay in force; save the file again once the program writing it has closed it: ",
                rejected.Field(AuditFieldNames.Failures));
            AcmeResponse degraded = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
            Assert.Contains(""""configuration":{"status":"degraded","rejected":[{"section":"appsettings.Production.json","""", degraded.Body);
        }

        file.Save(Corrected);

        Assert.Equal(5, PermitLimit(harness));
        AcmeResponse healthy = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.Contains(""""configuration":{"status":"healthy"}"""", healthy.Body);
    }

    [Fact]
    public void At_startup_a_file_that_cannot_be_opened_stops_the_start()
    {
        // There is no last good reading to keep.
        using SettingsFileOnDisk file = new(Good, optional: true);
        using IDisposable held = file.HoldOpen(Good);

        Assert.Throws<IOException>(() => new ConfigurationBuilder().Add(file.Source()).Build());
    }

    [Fact]
    public void A_file_missing_or_unreadable_before_a_judge_is_bound_keeps_its_last_good_values_all_the_same()
    {
        using SettingsFileOnDisk file = new(Good, optional: true);
        var configuration = (ConfigurationRoot)new ConfigurationBuilder().Add(file.Source(watched: false)).Build();

        file.Delete();
        configuration.Reload();
        Assert.Equal("3", configuration["Acme:RateLimiting:NewAccount:PermitLimit"]);

        file.Save(Good);
        using (file.HoldOpen(Corrected))
        {
            configuration.Reload();
        }

        Assert.Equal("3", configuration["Acme:RateLimiting:NewAccount:PermitLimit"]);

        using (file.DenyRead())
        {
            configuration.Reload();
        }

        Assert.Equal("3", configuration["Acme:RateLimiting:NewAccount:PermitLimit"]);

        configuration.Reload();
        Assert.Equal("5", configuration["Acme:RateLimiting:NewAccount:PermitLimit"]);
        configuration.Dispose();
    }

    [Fact]
    public void Every_JSON_settings_file_the_host_adds_is_read_so_that_it_keeps_its_last_good_reading()
    {
        using AcmeServerHarness harness = new();
        using HttpClient client = harness.CreateClient();
        var configuration = (IConfigurationRoot)harness.Services.GetRequiredService<IConfiguration>();

        Assert.DoesNotContain(configuration.Providers, provider => provider.GetType() == typeof(JsonConfigurationProvider));
        SettingsFileProvider shipped = Assert.Single(
            configuration.Providers.OfType<SettingsFileProvider>(),
            provider => provider.Source.Path == "appsettings.json");
        Assert.NotNull(shipped.Judge);
    }

    [Fact]
    public void At_startup_a_file_that_is_not_valid_JSON_stops_the_start()
    {
        // There is no last good reading to keep.
        using SettingsFileOnDisk file = new(Malformed);

        Assert.Throws<InvalidDataException>(() => new ConfigurationBuilder().Add(file.Source()).Build());
    }

    [Fact]
    public void A_file_read_again_before_a_judge_is_bound_keeps_its_last_good_values_all_the_same()
    {
        using SettingsFileOnDisk file = new(Good);
        var configuration = (ConfigurationRoot)new ConfigurationBuilder().Add(file.Source(watched: false)).Build();

        file.Save(Malformed);
        configuration.Reload();
        Assert.Equal("3", configuration["Acme:RateLimiting:NewAccount:PermitLimit"]);

        file.Save(Corrected);
        configuration.Reload();
        Assert.Equal("5", configuration["Acme:RateLimiting:NewAccount:PermitLimit"]);

        configuration.Dispose();
    }

    [Fact]
    public void A_disposed_file_is_no_longer_watched()
    {
        using SettingsFileOnDisk file = new(Good);
        var configuration = (ConfigurationRoot)new ConfigurationBuilder().Add(file.Source()).Build();

        configuration.Dispose();
        file.Save(Corrected);

        Assert.Equal("3", configuration["Acme:RateLimiting:NewAccount:PermitLimit"]);
    }

    [Fact]
    public void Only_the_hosts_plain_JSON_sources_are_replaced_and_each_keeps_its_settings()
    {
        ConfigurationBuilder builder = new();
        builder.AddJsonFile("appsettings.json", optional: true, reloadOnChange: true);
        builder.AddInMemoryCollection();

        builder.KeepLastGoodSettingsFiles();

        SettingsFileSource replaced = Assert.IsType<SettingsFileSource>(builder.Sources[0]);
        Assert.Equal("appsettings.json", replaced.Path);
        Assert.True(replaced.Optional);
        Assert.True(replaced.WatchForChanges);
        Assert.False(replaced.ReloadOnChange);
        Assert.IsNotType<SettingsFileSource>(builder.Sources[1]);
    }

    [Fact]
    public void A_file_named_without_a_provider_of_its_own_is_read_from_the_hosts_base_path()
    {
        // What the host's own sources are: a relative name, resolved against the content root.
        DirectoryInfo directory = Directory.CreateTempSubdirectory("tmc-acme-settings-");

        try
        {
            File.WriteAllText(Path.Combine(directory.FullName, "appsettings.json"), Good);
            ConfigurationBuilder builder = new();
            builder.SetBasePath(directory.FullName);
            builder.Add(new SettingsFileSource { Path = "appsettings.json", Optional = false });

            IConfigurationRoot configuration = builder.Build();

            Assert.Equal("3", configuration["Acme:RateLimiting:NewAccount:PermitLimit"]);
            (configuration as IDisposable)?.Dispose();
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void A_save_is_read_only_once_the_reload_delay_has_passed()
    {
        // An editor's save is heard before the file is complete; reading it at once would read
        // half a file.
        using SettingsFileOnDisk file = new(Good);
        SettingsFileSource source = file.Source();
        source.ReloadDelay = 500;
        var configuration = (ConfigurationRoot)new ConfigurationBuilder().Add(source).Build();
        var saving = System.Diagnostics.Stopwatch.StartNew();

        file.Save(Corrected);

        Assert.True(saving.Elapsed >= TimeSpan.FromMilliseconds(400), $"The save was read after {saving.Elapsed}.");
        Assert.Equal("5", configuration["Acme:RateLimiting:NewAccount:PermitLimit"]);
        configuration.Dispose();
    }

    [Fact]
    public void Keeping_the_last_good_reading_needs_the_configuration_it_is_kept_in()
    {
        Assert.Throws<ArgumentNullException>(() => SettingsFiles.KeepLastGoodSettingsFiles(null!));
    }

    [Fact]
    public void Reporting_reloads_needs_the_applications_services()
    {
        ArgumentNullException refused = Assert.Throws<ArgumentNullException>(() => SettingsFiles.ReportReloads(null!));

        // The name is pinned (ADR 0121): without the guard, GetRequiredService throws the same
        // exception type for its own parameter, so the type alone cannot tell the guard is there.
        Assert.Equal("services", refused.ParamName);
    }
}
