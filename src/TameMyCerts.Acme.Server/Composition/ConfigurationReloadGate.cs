using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>
/// Lets a settings file change reach the options of one section only when the section still
/// validates, so that a bad edit keeps the previous values in force instead of making every read
/// throw (ADR 0059).
/// </summary>
/// <remarks>
/// <para>
/// The options monitor rebuilds its object inside the configuration's own change callback and
/// re-runs the validators as it does; a value that fails leaves the monitor with nothing cached and
/// every later read rethrowing. This class is the monitor's change-token source in place of the
/// framework's: when the <see cref="ConfigurationReload"/> hears the configuration reload, it has
/// the gate judge first; the gate binds a scratch copy of the section, runs the same validators the
/// start ran, and only then signals the monitor — which rebuilds from a
/// section already known to pass. A section that fails is reported to the
/// <see cref="ConfigurationReloadJudge"/> and the monitor hears nothing, so what it serves is the
/// last configuration that was valid.
/// </para>
/// <para>
/// One gate per options type, and one judgement per section per reload: a file whose Validation
/// section is wrong still applies its RateLimiting change.
/// </para>
/// </remarks>
/// <typeparam name="TOptions">The options type bound from the section.</typeparam>
public sealed class ConfigurationReloadGate<TOptions> : IOptionsChangeTokenSource<TOptions>, IConfigurationReloadGate
    where TOptions : class, new()
{
    private readonly IConfigurationSection _section;
    private readonly IReadOnlyList<IValidateOptions<TOptions>> _validators;
    private readonly ConfigurationReloadJudge _judge;
    private readonly string _reportedAs;
    private ConfigurationReloadToken _token = new();

    /// <summary>Guards the options bound from <paramref name="section"/> with <paramref name="validators"/>.</summary>
    /// <param name="section">The configuration section the options are bound from.</param>
    /// <param name="validators">The validators the start ran on the section; run again on every reload.</param>
    /// <param name="judge">Where a verdict is recorded, for the readiness report and the audit trail.</param>
    /// <param name="reportedAs">
    /// What a verdict names, and a rejection masks from Audit Event 4002: the section's own path when
    /// null. Options bound from a section that holds other options as well, as the Trusted Proxies are
    /// bound from <c>Acme</c>, name their one setting instead, so that a rejection of it neither hides
    /// the other settings' changes nor names the whole section.
    /// </param>
    public ConfigurationReloadGate(
        IConfigurationSection section,
        IEnumerable<IValidateOptions<TOptions>> validators,
        ConfigurationReloadJudge judge,
        string? reportedAs = null)
    {
        ArgumentNullException.ThrowIfNull(section);
        ArgumentNullException.ThrowIfNull(validators);
        ArgumentNullException.ThrowIfNull(judge);

        _section = section;
        _validators = [.. validators];
        _judge = judge;
        _reportedAs = reportedAs ?? section.Path;
    }

    /// <inheritdoc/>
    public string? Name => Options.DefaultName;

    /// <inheritdoc/>
    public IChangeToken GetChangeToken() => _token;

    /// <inheritdoc/>
    public void JudgeReload()
    {
        List<string> failures = [];
        TOptions candidate = new();

        try
        {
            _section.Bind(candidate);
        }
        catch (InvalidOperationException exception)
        {
            // A value the binder cannot convert at all ("soon" for a number) throws before any
            // validator runs; it is a failed validation of the section, naming the setting, so it
            // is reported rather than escaping on the file watcher's thread.
            failures.Add(exception.Message);
        }

        if (failures.Count is 0)
        {
            foreach (IValidateOptions<TOptions> validator in _validators)
            {
                ValidateOptionsResult result = validator.Validate(Options.DefaultName, candidate);

                if (result.Failed)
                {
                    failures.AddRange(result.Failures!);
                }
            }
        }

        if (_judge.Accepts(_reportedAs, failures))
        {
            // A fresh token first, so that a monitor re-subscribing from the callback gets one
            // that has not fired, then the old one is fired for everyone holding it.
            Interlocked.Exchange(ref _token, new ConfigurationReloadToken()).OnReload();
        }
    }
}

/// <summary>
/// One section's reload gate, as the <see cref="ConfigurationReload"/> drives it: told to judge
/// the section each time the configuration reloads, in the order the gates were registered.
/// </summary>
public interface IConfigurationReloadGate
{
    /// <summary>
    /// Judges the section as it now reads, reports the verdict to the
    /// <see cref="ConfigurationReloadJudge"/>, and signals the options monitor only when it passes.
    /// </summary>
    void JudgeReload();
}
