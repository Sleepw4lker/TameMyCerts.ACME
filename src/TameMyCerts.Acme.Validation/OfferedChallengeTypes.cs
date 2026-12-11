using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The challenge types this deployment offers: every type the build implements, unless
/// <c>Acme:Validation:OfferedChallengeTypes</c> names fewer (ADR 0053).
/// </summary>
/// <remarks>
/// <para>
/// Read again when the setting changes, and stated in the Diagnostic Log each time it is read, so
/// that the offer an administrator believes is in force is in the log rather than inferred from
/// what clients are shown. A value that cannot be read never arrives here:
/// <see cref="ValidationOptionsValidator"/> refuses to start on one, and a reload that fails it
/// keeps the previous offer in force (ADR 0059), so a deployment that narrowed its offer and then
/// mistyped it goes on offering exactly what it offered before the edit.
/// </para>
/// <para>
/// One for the process, like <see cref="ValidationTargetPolicy"/>, so that a change is parsed and
/// logged once rather than once per request.
/// </para>
/// </remarks>
public sealed partial class OfferedChallengeTypes
{
    private static readonly string s_setting =
        $"{ValidationOptions.SectionName}:{nameof(ValidationOptions.OfferedChallengeTypes)}";

    private readonly IReadOnlyCollection<string> _implemented;
    private readonly IOptionsMonitor<ValidationOptions> _options;
    private readonly ILogger<OfferedChallengeTypes> _logger;
    private readonly Lock _gate = new();

    private Effective _effective;

    /// <summary>Reads the configured offer, and states it in the Diagnostic Log as it does.</summary>
    /// <param name="implemented">Every challenge type registered in the build, one per validator.</param>
    /// <param name="options">The Validation settings, re-read when they change.</param>
    /// <param name="logger">Where the offer in effect is stated.</param>
    public OfferedChallengeTypes(
        IEnumerable<ImplementedChallengeType> implemented,
        IOptionsMonitor<ValidationOptions> options,
        ILogger<OfferedChallengeTypes> logger)
    {
        ArgumentNullException.ThrowIfNull(implemented);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);

        _implemented = [.. implemented.Select(type => type.Name)];
        _options = options;
        _logger = logger;
        _effective = Parse(options.CurrentValue, _implemented, logger);
    }

    /// <summary>Whether this deployment offers Challenges of the type, spelled as the build spells it.</summary>
    /// <param name="type">A challenge type on the wire, for example <c>http-01</c>.</param>
    public bool Offers(string type) => Current().Types.Contains(type);

    private static Effective Parse(ValidationOptions options, IReadOnlyCollection<string> implemented, ILogger logger)
    {
        IReadOnlySet<string> types = ValidationOptions.ParseChallengeTypes(options.OfferedChallengeTypes, implemented);

        if (logger.IsEnabled(LogLevel.Information))
        {
            string offer = string.Join(", ", types.Order(StringComparer.Ordinal));
            LogOfferInEffect(logger, s_setting, offer);
        }

        return new Effective(options, types);
    }

    [LoggerMessage(EventId = 1, Level = LogLevel.Information, Message = "{Setting} is in effect: {Types}.")]
    private static partial void LogOfferInEffect(ILogger logger, string setting, string types);

    /// <summary>The offer for the setting as it stands, re-read only when it has changed.</summary>
    private Effective Current()
    {
        ValidationOptions options = _options.CurrentValue;

        lock (_gate)
        {
            if (!_effective.WasReadFrom(options))
            {
                _effective = Parse(options, _implemented, _logger);
            }

            return _effective;
        }
    }

    /// <summary>
    /// The types as they were last read, with a copy of the configured list they were read from.
    /// A copy rather than the <see cref="ValidationOptions"/> it came from, because that object
    /// is the one the binder reuses: a snapshot of a mutable thing is no snapshot. A missing list
    /// and an empty one compare alike, which is safe because an empty one never arrives here.
    /// </summary>
    private sealed class Effective(ValidationOptions source, IReadOnlySet<string> types)
    {
        private readonly string[] _source = [.. source.OfferedChallengeTypes ?? []];

        public IReadOnlySet<string> Types { get; } = types;

        // Stryker disable once NullCoalescing: the call binds to the span overload of SequenceEqual, which reads a null array as an empty one, so dropping the fallback changes no answer
        public bool WasReadFrom(ValidationOptions options) =>
            (options.OfferedChallengeTypes ?? []).SequenceEqual(_source, StringComparer.Ordinal);
    }
}
