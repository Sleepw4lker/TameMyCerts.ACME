using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Tests.Fakes;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// The configuration reload on its own: one listener that has the gates judge in the order they
/// were registered, then judges the <c>Logging</c> section, then records the reload.
/// </summary>
public sealed class ConfigurationReloadOrderTests
{
    private readonly FakeAuditSink _audit = new();
    private readonly CorrelationContext _correlation = new(NullLogger<CorrelationContext>.Instance);
    private readonly ConfigurationReloadJudge _judge;
    private readonly IConfigurationRoot _configuration = new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?> { ["Logging:LogLevel:Default"] = "Warning" })
        .Build();

    public ConfigurationReloadOrderTests()
    {
        _judge = new ConfigurationReloadJudge(_audit, _correlation, TimeProvider.System, NullLogger<ConfigurationReloadJudge>.Instance);
    }

    private ConfigurationReload Reload(params IConfigurationReloadGate[] gates) =>
        new(_configuration, gates, _judge, _audit, _correlation);

    [Fact]
    public async Task The_gates_judge_in_the_order_they_were_registered_before_the_Logging_section_is_judged_and_the_reload_recorded()
    {
        List<string> judged = [];
        using ConfigurationReload reload = Reload(
            new RecordingGate("Acme:Discovery", judged, _judge, _audit),
            new RecordingGate("Acme:Validation", judged, _judge, _audit),
            new RecordingGate("Acme:RateLimiting", judged, _judge, _audit));
        await reload.StartAsync(TestContext.Current.CancellationToken);

        _configuration["Logging:LogLevel:Default"] = "Loud";
        _configuration["Acme:Discovery:RefreshInterval"] = "00:30:00";
        _configuration.Reload();

        Assert.Equal(
            [
                "Acme:Discovery with no section rejected and nothing recorded",
                "Acme:Validation with no section rejected and nothing recorded",
                "Acme:RateLimiting with no section rejected and nothing recorded",
            ],
            judged);
        Assert.Equal(
            [AuditEvents.ConfigurationReloadRejected.Id, AuditEvents.ConfigurationReloaded.Id],
            _audit.Written.Select(auditEvent => auditEvent.Id));
        Assert.Equal("Logging", _audit.One(AuditEvents.ConfigurationReloadRejected).Field(AuditFieldNames.Section));
        Assert.Equal(
            "Acme:Discovery:RefreshInterval: added '00:30:00'",
            _audit.One(AuditEvents.ConfigurationReloaded).Field(AuditFieldNames.Changes));
    }

    [Fact]
    public async Task A_gate_that_throws_stops_neither_the_gates_after_it_nor_the_record_of_the_reload()
    {
        // Each gate was a listener of its own on the reload token before: one that threw stopped
        // none of the others, the reload was still recorded, and the token surfaced the failure.
        List<string> judged = [];
        InvalidOperationException failure = new("The options monitor's listener failed.");
        using ConfigurationReload reload = Reload(
            new ThrowingGate(failure),
            new RecordingGate("Acme:Validation", judged, _judge, _audit));
        await reload.StartAsync(TestContext.Current.CancellationToken);

        _configuration["Acme:Discovery:RefreshInterval"] = "00:30:00";
        AggregateException thrown = Assert.Throws<AggregateException>(_configuration.Reload);

        Assert.Same(failure, Assert.Single(thrown.InnerExceptions));
        Assert.Equal(["Acme:Validation with no section rejected and nothing recorded"], judged);
        Assert.Equal(
            "Acme:Discovery:RefreshInterval: added '00:30:00'",
            _audit.One(AuditEvents.ConfigurationReloaded).Field(AuditFieldNames.Changes));
    }

    [Fact]
    public async Task Several_gates_that_throw_are_surfaced_together_after_the_reload_is_recorded()
    {
        InvalidOperationException first = new("First listener failed.");
        InvalidOperationException second = new("Second listener failed.");
        using ConfigurationReload reload = Reload(new ThrowingGate(first), new ThrowingGate(second));
        await reload.StartAsync(TestContext.Current.CancellationToken);

        _configuration["Acme:Discovery:RefreshInterval"] = "00:30:00";
        AggregateException thrown = Assert.Throws<AggregateException>(_configuration.Reload);

        AggregateException surfaced = Assert.IsType<AggregateException>(Assert.Single(thrown.InnerExceptions));
        Assert.Equal([first, second], surfaced.InnerExceptions);
        Assert.Single(_audit.Of(AuditEvents.ConfigurationReloaded));
    }

    [Fact]
    public async Task A_reload_between_construction_and_start_is_judged_once_at_the_start()
    {
        // The host constructs its hosted services before the options monitors first read their
        // values, and starts them after: an edit in between was heard by no one.
        List<string> judged = [];
        using ConfigurationReload reload = Reload(new RecordingGate("Acme:Discovery", judged, _judge, _audit));

        _configuration["Acme:Discovery:RefreshInterval"] = "00:30:00";
        _configuration.Reload();
        await reload.StartAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["Acme:Discovery with no section rejected and nothing recorded"], judged);
        Assert.Equal(
            "Acme:Discovery:RefreshInterval: added '00:30:00'",
            _audit.One(AuditEvents.ConfigurationReloaded).Field(AuditFieldNames.Changes));
    }

    [Fact]
    public async Task A_start_with_the_reading_unchanged_judges_nothing()
    {
        // Judging on every start would signal every options monitor and fire its change listeners.
        List<string> judged = [];
        using ConfigurationReload reload = Reload(new RecordingGate("Acme:Discovery", judged, _judge, _audit));

        _configuration.Reload();
        await reload.StartAsync(TestContext.Current.CancellationToken);

        Assert.Empty(judged);
        Assert.Empty(_audit.Written);
    }

    [Fact]
    public async Task A_reload_after_disposal_is_judged_by_nobody()
    {
        List<string> judged = [];
        ConfigurationReload reload = Reload(new RecordingGate("Acme:Discovery", judged, _judge, _audit));
        await reload.StartAsync(TestContext.Current.CancellationToken);
        await reload.StopAsync(TestContext.Current.CancellationToken);

        reload.Dispose();
        _configuration["Logging:LogLevel:Default"] = "Debug";
        _configuration.Reload();

        Assert.Empty(judged);
        Assert.Empty(_audit.Written);
    }

    [Fact]
    public void Disposal_before_a_start_has_nothing_to_unsubscribe()
    {
        ConfigurationReload reload = Reload();

        reload.Dispose();
    }

    private sealed class ThrowingGate(Exception failure) : IConfigurationReloadGate
    {
        public void JudgeReload() => throw failure;
    }

    private sealed class RecordingGate(string section, List<string> judged, ConfigurationReloadJudge judge, FakeAuditSink audit)
        : IConfigurationReloadGate
    {
        public void JudgeReload()
        {
            string rejected = judge.Rejected.Count is 0 ? "no section rejected" : "a section rejected";
            string recorded = audit.Written.Count is 0 ? "nothing recorded" : "something recorded";
            judged.Add($"{section} with {rejected} and {recorded}");
        }
    }
}
