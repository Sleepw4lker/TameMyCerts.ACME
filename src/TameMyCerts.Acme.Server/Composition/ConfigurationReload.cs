using System.Runtime.ExceptionServices;
using Microsoft.Extensions.Primitives;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Logging;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>
/// Judges one settings reload whole: hears the configuration's reload once, has every section's
/// <see cref="IConfigurationReloadGate"/> judge it in the order the gates were registered, judges
/// the <c>Logging</c> section, and then records what changed as one configuration reload Audit
/// Event (ADR 0059).
/// </summary>
/// <remarks>
/// <para>
/// The only listener on the configuration's reload token that judges or reports a reload, so that
/// the order of judgement is the one written here rather than the order the token happens to call
/// its listeners in. The gates stay the options monitors' change-token sources; they judge when
/// told to, not on their own.
/// </para>
/// <para>
/// The reload is audited as a diff against the values in force, and a token that fires with
/// nothing changed — file watchers do — writes nothing. The logging levels are judged here,
/// having no gate of their own: a level the logging stack refuses is reported to the
/// <see cref="ConfigurationReloadJudge"/> as a gate reports its section. Every section the judge
/// holds rejected, a gated one or <c>Logging</c>, keeps its previous values in force and is left
/// out of the diff until a reload of it is accepted, which is then diffed against those values.
/// </para>
/// <para>
/// A settings file that cannot be read is judged before any of this, by the
/// <see cref="SettingsFileProvider"/> on the file watcher's thread, and raises no reload.
/// </para>
/// </remarks>
public sealed class ConfigurationReload(
    IConfiguration configuration,
    IEnumerable<IConfigurationReloadGate> gates,
    ConfigurationReloadJudge judge,
    IAuditSink audit,
    CorrelationContext correlation) : IHostedService, IDisposable
{
    /// <summary>The correlation identifier a configuration reload event carries.</summary>
    public const string ReloadCorrelationId = "configuration-reload";

    private readonly IReadOnlyList<IConfigurationReloadGate> _gates = [.. gates];
    private IReadOnlyDictionary<string, string> _lastReading = ConfigurationChangeSummary.Snapshot(configuration);
    private IDisposable? _subscription;

    /// <summary>
    /// Subscribes to configuration reloads; each is judged when it fires. A reload that came
    /// between this object's construction and now, which nothing was listening for, is judged
    /// once here.
    /// </summary>
    /// <remarks>
    /// The host constructs its hosted services before it validates the options at startup, which is
    /// when the options monitors first read their values, and starts them only after. An edit in
    /// between would otherwise be judged by no one: its section's monitor never signalled, and even
    /// a valid edit out of force until the next one. Judging only when the reading did change keeps
    /// an ordinary start from signalling every monitor and firing its change listeners.
    /// </remarks>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        _subscription = ChangeToken.OnChange(configuration.GetReloadToken, Judge);

        if (ConfigurationChangeSummary.Describe(_lastReading, ConfigurationChangeSummary.Snapshot(configuration)).Length > 0)
        {
            Judge();
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>Stops listening for configuration reloads.</summary>
    public void Dispose() => _subscription?.Dispose();

    private void Judge()
    {
        // Every gate judges even when one before it throws, and the reload is still recorded, as
        // when each gate was a listener of its own; the failures are surfaced after, as the reload
        // token surfaces those of its listeners.
        List<Exception> failures = [];

        foreach (IConfigurationReloadGate gate in _gates)
        {
            try
            {
                gate.JudgeReload();
            }
            catch (Exception exception)
            {
                failures.Add(exception);
            }
        }

        Record();

        if (failures.Count is 1)
        {
            ExceptionDispatchInfo.Throw(failures[0]);
        }

        // Stryker disable once Equality: a single failure is thrown as itself above, so here there are none or at least two
        if (failures.Count > 1)
        {
            throw new AggregateException(failures);
        }
    }

    private void Record()
    {
        // The logging levels have no gate of their own; the logging stack refuses the whole
        // section and keeps its previous filters, so it is judged here, after the gates.
        judge.Accepts(LogLevelSettings.SectionName, [.. LogLevelSettings.Refused(configuration).Values]);

        // Every section that stands rejected, on this reload or an earlier one not yet corrected,
        // keeps its last accepted reading, the one in force: the diff records only what took
        // effect, and the reload that corrects the section is diffed against what it replaces.
        IReadOnlyDictionary<string, string> reading = ConfigurationChangeSummary.Snapshot(configuration);

        foreach (ConfigurationRejection rejection in judge.Rejected)
        {
            reading = ConfigurationChangeSummary.KeepSection(reading, _lastReading, rejection.Section);
        }

        string changes = ConfigurationChangeSummary.Describe(_lastReading, reading);
        _lastReading = reading;

        if (changes.Length is 0)
        {
            return;
        }

        using (correlation.Begin(ReloadCorrelationId))
        {
            audit.Write(AuditEvents.ConfigurationReloadedEvent(AuditEnvelope.ForService(correlation.Current), changes));
        }
    }
}
