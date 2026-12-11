using Microsoft.Extensions.Configuration;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>A reload is audited as what changed, never as the value of a secret.</summary>
public sealed class ConfigurationChangeSummaryTests
{
    private static IReadOnlyDictionary<string, string> Snapshot(params (string Key, string? Value)[] values) =>
        ConfigurationChangeSummary.Snapshot(new ConfigurationBuilder()
            .AddInMemoryCollection(values.ToDictionary(pair => pair.Key, pair => pair.Value))
            .Build());

    [Fact]
    public void The_snapshot_covers_the_audited_sections_only_and_skips_section_nodes()
    {
        IReadOnlyDictionary<string, string> snapshot = Snapshot(
            ("Acme:BaseUrl", "https://acme.example.test"),
            ("Acme:Discovery:RefreshInterval", "00:05:00"),
            ("Logging:LogLevel:Default", "Information"),
            ("ASPNETCORE_ENVIRONMENT", "Production"),
            ("Acme:Empty", null));

        Assert.Equal(
            ["Acme:BaseUrl", "Acme:Discovery:RefreshInterval", "Logging:LogLevel:Default"],
            snapshot.Keys.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Changes_additions_and_removals_are_listed_by_key_in_order()
    {
        string changes = ConfigurationChangeSummary.Describe(
            Snapshot(("Acme:Validation:RetryDelays", "00:00:10"), ("Acme:Discovery:RefreshInterval", "00:05:00"), ("Acme:BaseUrl", "https://a")),
            Snapshot(("Acme:Validation:RetryDelays", "00:00:05"), ("Logging:LogLevel:Default", "Debug"), ("Acme:BaseUrl", "https://a")));

        Assert.Equal(
            "Acme:Discovery:RefreshInterval: removed; Acme:Validation:RetryDelays: '00:00:10' -> '00:00:05'; Logging:LogLevel:Default: added 'Debug'",
            changes);
    }

    [Fact]
    public void A_list_is_one_entry_with_its_items_joined_never_one_entry_per_index()
    {
        string changes = ConfigurationChangeSummary.Describe(
            Snapshot(("Acme:Validation:RetryDelays:0", "00:00:10")),
            Snapshot(("Acme:Validation:RetryDelays:0", "00:00:05"), ("Acme:Validation:RetryDelays:1", "00:00:15")));

        Assert.Equal("Acme:Validation:RetryDelays: '00:00:10' -> '00:00:05,00:00:15'", changes);
    }

    [Fact]
    public void The_items_of_a_list_are_joined_in_the_order_of_their_indices()
    {
        (string, string?)[] items = [.. Enumerable.Range(0, 11).Reverse().Select(index => ($"Acme:Health:PermittedReadinessCallers:{index}", (string?)$"10.{index}.0.0/16"))];

        IReadOnlyDictionary<string, string> snapshot = Snapshot(items);

        Assert.Equal(
            string.Join(',', Enumerable.Range(0, 11).Select(index => $"10.{index}.0.0/16")),
            Assert.Single(snapshot, entry => entry.Key == "Acme:Health:PermittedReadinessCallers").Value);
        Assert.Single(snapshot);
    }

    [Fact]
    public void An_empty_list_is_an_entry_with_an_empty_value()
    {
        Assert.Equal(
            "Acme:Validation:OfferedChallengeTypes: 'dns-01' -> ''",
            ConfigurationChangeSummary.Describe(
                Snapshot(("Acme:Validation:OfferedChallengeTypes:0", "dns-01")),
                Snapshot(("Acme:Validation:OfferedChallengeTypes", string.Empty))));
    }

    [Fact]
    public void A_section_whose_keys_are_not_all_indices_is_not_a_list()
    {
        IReadOnlyDictionary<string, string> snapshot = Snapshot(("Logging:LogLevel:0", "Debug"), ("Logging:LogLevel:Default", "Warning"));

        Assert.Equal(["Logging:LogLevel:0", "Logging:LogLevel:Default"], snapshot.Keys.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void An_empty_string_over_a_list_is_read_as_the_list_the_binder_binds()
    {
        // The form check accepts an empty string, so one layer may say "" over another's array. The
        // binder binds the array, and the value an administrator is shown has to be the one in force.
        IConfiguration configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Acme:Validation:RetryDelays:0"] = "00:00:05",
                ["Acme:Validation:RetryDelays:1"] = "00:00:15",
            })
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Acme:Validation:RetryDelays"] = string.Empty })
            .Build();
        ValidationOptions bound = new();
        configuration.GetSection(ValidationOptions.SectionName).Bind(bound);

        Assert.Equal(["00:00:05", "00:00:15"], bound.RetryDelays!);
        Assert.Equal("00:00:05,00:00:15", ConfigurationChangeSummary.ValueOf(configuration.GetSection("Acme:Validation:RetryDelays")));
    }

    [Fact]
    public void A_kept_section_takes_its_keys_and_its_own_value_from_the_values_in_force()
    {
        IReadOnlyDictionary<string, string> kept = ConfigurationChangeSummary.KeepSection(
            Snapshot(("Acme:Validation:RetryDelays", "00:00:05"), ("Acme:Validation:Added", "new"), ("Acme:Health:AuditChannelMinimumRetention", "1.00:00:00")),
            Snapshot(("Acme:Validation:RetryDelays", "00:00:10"), ("Acme:Validation:Removed", "old"), ("Acme:Health:AuditChannelMinimumRetention", "7.00:00:00")),
            "acme:validation");

        Assert.Equal(
            "Acme:Health:AuditChannelMinimumRetention: '7.00:00:00' -> '1.00:00:00'",
            ConfigurationChangeSummary.Describe(
                Snapshot(("Acme:Validation:RetryDelays", "00:00:10"), ("Acme:Validation:Removed", "old"), ("Acme:Health:AuditChannelMinimumRetention", "7.00:00:00")),
                kept));
    }

    [Fact]
    public void A_kept_section_is_matched_at_a_section_boundary_never_as_a_prefix_of_another()
    {
        IReadOnlyDictionary<string, string> kept = ConfigurationChangeSummary.KeepSection(
            Snapshot(("Acme:Revocation", "perhaps"), ("Acme:RevocationX:Enabled", "true"), ("Acme:RevocationEnabled", "true")),
            Snapshot(("Acme:Revocation:Enabled", "false"), ("Acme:RevocationX:Enabled", "false")),
            "ACME:revocation");

        Assert.Equal(
            [("Acme:Revocation:Enabled", "false"), ("Acme:RevocationEnabled", "true"), ("Acme:RevocationX:Enabled", "true")],
            kept.OrderBy(entry => entry.Key, StringComparer.Ordinal).Select(entry => (entry.Key, entry.Value)));
    }

    [Fact]
    public void Nothing_changed_is_an_empty_summary_because_file_watchers_fire_twice()
    {
        IReadOnlyDictionary<string, string> reading = Snapshot(("Acme:BaseUrl", "https://a"));

        Assert.Equal(string.Empty, ConfigurationChangeSummary.Describe(reading, reading));
    }

    [Theory]
    [InlineData("Acme:ConnectionString")]
    [InlineData("Acme:Proxy:Password")]
    [InlineData("Acme:ClientSecret")]
    [InlineData("Acme:Credential")]
    [InlineData("Acme:ApiToken")]
    public void The_value_of_a_secret_is_never_shown_on_either_side(string key)
    {
        Assert.True(ConfigurationChangeSummary.IsSecret(key));
        Assert.Equal(
            $"{key}: (redacted) -> (redacted)",
            ConfigurationChangeSummary.Describe(Snapshot((key, "old-secret")), Snapshot((key, "new-secret"))));
        Assert.Equal($"{key}: added (redacted)", ConfigurationChangeSummary.Describe(Snapshot(), Snapshot((key, "new-secret"))));
    }

    [Fact]
    public void Keys_are_matched_case_insensitively_the_way_configuration_is()
    {
        Assert.Equal(string.Empty, ConfigurationChangeSummary.Describe(Snapshot(("acme:baseurl", "x")), Snapshot(("Acme:BaseUrl", "x"))));
    }
}
