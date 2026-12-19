using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Tests.Fakes;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// The judge and the gate at the edges the hosted application does not reach: several sections
/// rejected at once, several failures in one section, and the arguments they refuse.
/// </summary>
public sealed class ConfigurationReloadJudgeTests : IDisposable
{
    private readonly FakeAuditSink _audit = new();
    private readonly LogCapture _log = new();
    private readonly ILoggerFactory _loggerFactory;
    private readonly ConfigurationReloadJudge _judge;

    public ConfigurationReloadJudgeTests()
    {
        _loggerFactory = LoggerFactory.Create(builder => builder.AddProvider(_log).SetMinimumLevel(LogLevel.Trace));
        _judge = new ConfigurationReloadJudge(
            _audit,
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            new FakeTimeProvider(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero)),
            _loggerFactory.CreateLogger<ConfigurationReloadJudge>());
    }

    public void Dispose() => _loggerFactory.Dispose();

    [Fact]
    public void Rejected_sections_are_listed_in_the_order_of_their_paths_whatever_the_order_they_were_rejected_in()
    {
        _judge.Accepts("Acme:Validation", ["Acme:Validation:RetryDelays is wrong."]);
        _judge.Accepts("Acme:Health", ["Acme:Health:CertificationAuthorityProbeInterval is wrong."]);

        Assert.Equal(["Acme:Health", "Acme:Validation"], _judge.Rejected.Select(rejection => rejection.Section));
    }

    [Fact]
    public void Several_failures_of_one_section_are_one_Audit_Event_with_the_sentences_joined_by_a_space()
    {
        bool accepted = _judge.Accepts("Acme:Health", ["First failure.", "Second failure."]);

        Assert.False(accepted);
        AuditEvent rejected = _audit.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal("First failure. Second failure.", rejected.Field(AuditFieldNames.Failures));
    }

    [Fact]
    public void A_rejection_is_an_Error_in_the_Diagnostic_Log_and_its_end_an_Information_line()
    {
        // A settings change rejected is a condition an administrator acts on, so it is written at
        // the shipped default level (docs/operations/diagnostic-log.md); a section accepted that
        // stood rejected is noted at Information, and one that never was is not noted at all.
        _judge.Accepts("Acme:Validation", []);
        _judge.Accepts("Acme:Health", ["First failure.", "Second failure."]);
        _judge.Accepts("Acme:Health", []);

        Assert.Equal(
            [
                (LogLevel.Error, "The settings file changed, and section Acme:Health was rejected, so its previous values stay in force until it is corrected: First failure. Second failure."),
                (LogLevel.Information, "The settings file changed, and section Acme:Health, rejected before, is in force again."),
            ],
            _log.Entries.Select(entry => (entry.Level, entry.Message)));
        Assert.Empty(_judge.Rejected);
    }

    [Fact]
    public void The_judge_refuses_a_missing_section_or_failure_list()
    {
        Assert.Equal("section", Assert.Throws<ArgumentNullException>(() => _judge.Accepts(null!, [])).ParamName);
        Assert.Equal("failures", Assert.Throws<ArgumentNullException>(() => _judge.Accepts("Acme:Health", null!)).ParamName);
    }

    [Fact]
    public void The_gate_refuses_a_missing_section_validator_list_or_judge()
    {
        IConfigurationSection section = new ConfigurationBuilder().Build().GetSection(HealthOptions.SectionName);
        IValidateOptions<HealthOptions>[] validators = [new HealthOptionsValidator()];

        Assert.Equal("section", Assert.Throws<ArgumentNullException>(() => new ConfigurationReloadGate<HealthOptions>(null!, validators, _judge)).ParamName);
        Assert.Equal("validators", Assert.Throws<ArgumentNullException>(() => new ConfigurationReloadGate<HealthOptions>(section, null!, _judge)).ParamName);
        Assert.Equal("judge", Assert.Throws<ArgumentNullException>(() => new ConfigurationReloadGate<HealthOptions>(section, validators, null!)).ParamName);
    }
}
