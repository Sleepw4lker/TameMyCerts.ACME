using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>
/// Records the verdict on every reloaded configuration section, so that an edit that did not take
/// effect is in the Diagnostic Log, in the audit trail and in the readiness report rather than only
/// absent from the ACME Server's behaviour (ADR 0059).
/// </summary>
/// <remarks>
/// One for the process, shared by every <see cref="ConfigurationReloadGate{TOptions}"/>. A section
/// stays rejected until a reload of it passes; a reload that repeats the same failures writes
/// nothing more, because file watchers fire more than once for one save, as the reload event's
/// own deduplication already allows for.
/// </remarks>
public sealed partial class ConfigurationReloadJudge(
    IAuditSink audit,
    CorrelationContext correlation,
    TimeProvider clock,
    ILogger<ConfigurationReloadJudge> logger)
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, ConfigurationRejection> _rejected = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Every section whose last reload was refused, by section path.</summary>
    public IReadOnlyList<ConfigurationRejection> Rejected
    {
        get
        {
            lock (_gate)
            {
                return [.. _rejected.Values.OrderBy(rejection => rejection.Section, StringComparer.Ordinal)];
            }
        }
    }

    /// <summary>
    /// Whether the section's new values may take effect: yes when nothing failed, and the section's
    /// standing rejection, if any, is cleared; no otherwise, and the rejection is recorded.
    /// </summary>
    /// <param name="section">The configuration section judged, as its path, for example <c>Acme:Validation</c>.</param>
    /// <param name="failures">What the validators refused, one sentence each, empty when nothing was.</param>
    public bool Accepts(string section, IReadOnlyList<string> failures)
    {
        ArgumentNullException.ThrowIfNull(section);
        ArgumentNullException.ThrowIfNull(failures);

        if (failures.Count is 0)
        {
            bool cleared;

            lock (_gate)
            {
                cleared = _rejected.Remove(section);
            }

            if (cleared)
            {
                Log.Accepted(logger, section);
            }

            return true;
        }

        ConfigurationRejection rejection = new(section, clock.GetUtcNow(), failures);

        lock (_gate)
        {
            if (_rejected.TryGetValue(section, out ConfigurationRejection? standing) && standing.Failures.SequenceEqual(failures, StringComparer.Ordinal))
            {
                return false;
            }

            _rejected[section] = rejection;
        }

        string described = string.Join(" ", failures);
        Log.Rejected(logger, section, described);

        using (correlation.Begin(ConfigurationReload.ReloadCorrelationId))
        {
            audit.Write(AuditEvents.ConfigurationReloadRejectedEvent(
                AuditEnvelope.ForService(correlation.Current),
                section,
                described));
        }

        return false;
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "The settings file changed, and section {Section} was rejected, so its previous values stay in force until it is corrected: {Failures}")]
        public static partial void Rejected(ILogger logger, string section, string failures);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "The settings file changed, and section {Section}, rejected before, is in force again.")]
        public static partial void Accepted(ILogger logger, string section);
    }
}

/// <summary>A configuration section whose last reload was refused, and why.</summary>
/// <param name="Section">The section's path, for example <c>Acme:Validation</c>.</param>
/// <param name="RejectedAt">When the reload was refused.</param>
/// <param name="Failures">What the validators refused, one sentence each, naming the setting.</param>
public sealed record ConfigurationRejection(string Section, DateTimeOffset RejectedAt, IReadOnlyList<string> Failures);
