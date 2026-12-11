using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Server.Revocation;

/// <summary>
/// Whether this host can revoke while revocation is enabled: whether the AD CS administration
/// library, <c>certadm.dll</c>, loads. Raises Admin Event
/// <see cref="AdminEvents.AdministrationLibraryNotLoaded"/> while it does not, and clears it with
/// <see cref="AdminEvents.AdministrationLibraryNotLoadedCleared"/> once it does or revocation is
/// turned off (ADR 0015, ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// The library is part of Windows Server and absent on a Windows client. A host without it is
/// degraded, not refused: the ACME Server starts and issues, <c>revokeCert</c> is refused with
/// <c>revocationUnavailable</c>, and the Readiness Report names the condition, whether revocation
/// was enabled at the start or by a reload (ADR 0028). Refusing the start would only move the
/// outage to the next restart after an edit that enabled revocation.
/// </para>
/// <para>
/// The check connects to nothing. It runs when the ACME Server starts, whenever the revocation
/// settings are reloaded, and from the background cycle while the library has not loaded
/// (<see cref="AdministrationLibraryCheckWorkUnit"/>), so that a library that comes back clears the
/// condition without a restart. Once it has loaded it is not loaded again until revocation is turned
/// off and on. With revocation off nothing is loaded at all (ADR 0004). Checks never overlap, and a
/// check throws nothing but the cancellation of its wait for another.
/// </para>
/// <para>
/// Requests are coalesced: at most one check runs and at most one waits behind it, and a request
/// made while one is waiting joins it. One save of a settings file can signal a reload more than
/// once, and the reloads of a busy editing session should not each queue a load of the library.
/// </para>
/// </remarks>
public sealed partial class AdministrationLibraryCheck : IDisposable
{
    private readonly ICertificationAuthorityClient _certificationAuthority;
    private readonly IOptionsMonitor<RevocationOptions> _revocation;
    private readonly AdminConditionTracker _conditions;
    private readonly CorrelationContext _correlation;
    private readonly TimeProvider _clock;
    private readonly ILogger<AdministrationLibraryCheck> _logger;
    private readonly CoalescedRuns _runs;
    private volatile bool _unavailable;
    private volatile bool _loaded;

    /// <summary>Creates the check; one for the process.</summary>
    public AdministrationLibraryCheck(
        ICertificationAuthorityClient certificationAuthority,
        IOptionsMonitor<RevocationOptions> revocation,
        AdminConditionTrackers conditions,
        CorrelationContext correlation,
        TimeProvider clock,
        ILogger<AdministrationLibraryCheck> logger)
    {
        _certificationAuthority = certificationAuthority;
        _revocation = revocation;
        _conditions = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.AdministrationLibraryNotLoaded);
        _correlation = correlation;
        _clock = clock;
        _logger = logger;
        _runs = new CoalescedRuns(_ => RunAsync());
    }

    /// <summary>The condition key of Admin Events 6393 and 6394: one condition per host.</summary>
    public static string Condition => nameof(AdminEvents.AdministrationLibraryNotLoaded);

    /// <summary>
    /// What the last check found while revocation was enabled, or null: before the first check, and
    /// after one that found revocation off.
    /// </summary>
    public AdministrationLibraryState? Current { get; private set; }

    /// <summary>
    /// Whether the last check found revocation enabled and the library would not load. A check that
    /// finds revocation off resets it; a caller reads it once it has read revocation enabled.
    /// </summary>
    public bool IsUnavailable => _unavailable;

    /// <summary>Whether the background cycle has a check to make: revocation is enabled and the library has not loaded.</summary>
    public bool IsDue => _revocation.CurrentValue.Enabled && !_loaded;

    /// <summary>
    /// Loads the library while revocation is enabled and raises or clears the condition; with
    /// revocation off, loads nothing and clears it. Waits for a check already running, and joins the
    /// check already waiting behind it rather than queueing another; the task ends when the check it
    /// started or joined has ended. The wait is all <paramref name="cancellationToken"/> cancels,
    /// since loading the library connects to nothing and takes no time worth cancelling: the check
    /// itself still runs. Throws nothing else.
    /// </summary>
    public Task CheckAsync(CancellationToken cancellationToken) => _runs.RunAsync(cancellationToken);

    /// <inheritdoc/>
    public void Dispose() => _runs.Dispose();

    private async Task RunAsync()
    {
        using IDisposable scope = _correlation.Begin(CorrelationContext.NewIdentifier());

        if (!_revocation.CurrentValue.Enabled)
        {
            Current = null;
            _unavailable = false;
            _loaded = false;
            _conditions.Absent(Condition, _ => Cleared(Resolutions.RevocationDisabled));

            return;
        }

        DateTimeOffset now = _clock.GetUtcNow();

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await _certificationAuthority.VerifyAdministrationAvailableAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            // Once per episode: the background cycle tries again every 30 seconds while it lasts.
            if (!_unavailable)
            {
                Log.NotLoaded(_logger, exception);
            }

            Current = new AdministrationLibraryState(now, exception.Message);
            _unavailable = true;
            Raise(exception.Message, now);

            return;
        }

        Current = new AdministrationLibraryState(now, Failure: null);
        _unavailable = false;
        _loaded = true;
        _conditions.Absent(Condition, _ => Cleared(Resolutions.Loaded));
    }

    private void Raise(string reason, DateTimeOffset now)
    {
        string correlationId = _correlation.Current;
        AdminConditionEvent raising = new(AdminEvents.AdministrationLibraryNotLoaded, correlationId, [], [reason]);

        // Stryker disable once Initializer: not strictly equivalent; the tracker dates a new condition by the same clock, read again a moment later with nothing in between, and Since is written to the second
        _conditions.Present(new AdminConditionFact(Condition) { Since = now }, _ => raising, _ => Cleared(Resolutions.Loaded));
    }

    private AdminConditionEvent Cleared(string resolution) =>
        new(AdminEvents.AdministrationLibraryNotLoadedCleared, _correlation.Current, [], [resolution]);

    /// <summary>Why Admin Event 6394 ended the condition, its <c>Resolution</c> field.</summary>
    public static class Resolutions
    {
        /// <summary>The library loads: certificates can be revoked.</summary>
        public const string Loaded = "Loaded";

        /// <summary>Revocation was turned off, so the library is no longer needed; nothing says it would load.</summary>
        public const string RevocationDisabled = "RevocationDisabled";
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Revocation is enabled, but the AD CS administration library could not be loaded on this host, so no " +
                "certificate can be revoked until it can. Admin Event 6393 says what to do.")]
        public static partial void NotLoaded(ILogger logger, Exception exception);
    }
}

/// <summary>What an <see cref="AdministrationLibraryCheck"/> found while revocation was enabled.</summary>
/// <param name="CheckedAt">When the library was last tried.</param>
/// <param name="Failure">Why it would not load, in the words of the failure; null when it loaded.</param>
public sealed record AdministrationLibraryState(DateTimeOffset CheckedAt, string? Failure);
