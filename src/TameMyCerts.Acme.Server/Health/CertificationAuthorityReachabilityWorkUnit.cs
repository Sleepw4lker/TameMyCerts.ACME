using System.Globalization;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Server.Revocation;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Reaches every Certification Authority served with the Connect-Only Probe, so that readiness
/// and Servability know what each of them answers before a client's Order finds out.
/// </summary>
/// <remarks>
/// <para>
/// The probe establishes the connection and reads the Certification Authority's name and the
/// Certificate Templates it has loaded; it submits nothing, so nothing lands in the CA database
/// and nothing is enumerated (ADR 0019). Each Certification Authority ends the round reached,
/// Refused or unreachable (ADR 0061), and every one is probed at once, whatever the others found:
/// one CA being down or in maintenance is a fact to report, not a failure of this unit.
/// </para>
/// <para>
/// It keeps a schedule of its own, the way the discovery refresh does, because the discovery
/// cycle ticks more often than this answer changes. It runs in the discovery cycle, not the
/// background cycle: the probe is a DCOM round trip, and Validation must not wait behind it (ADR 0005).
/// A cycle inside the probe interval reports <see cref="BackgroundWorkUnitRun.NotDue"/>.
/// </para>
/// <para>
/// DCOM itself may never fail a call to a Certification Authority whose host is up and whose
/// service has stopped answering, so each of the round's calls (the enumeration, and each
/// Connect-Only and Administration Probe) is given <see cref="CallDeadline"/>. A probe that misses
/// it counts as not answered, and the round records without waiting for it; the call is left to
/// finish on its own thread, and until it does no second call of the same kind is made to that
/// Certification Authority. So a round always ends, and a Certification Authority that hangs for
/// hours holds at most two pool threads.
/// </para>
/// </remarks>
public sealed partial class CertificationAuthorityReachabilityWorkUnit(
    ICertificationAuthorityCatalog catalog,
    ICertificationAuthorityClient certificationAuthorities,
    CertificationAuthorityReachabilityMonitor monitor,
    IOptionsMonitor<HealthOptions> options,
    IOptionsMonitor<RevocationOptions> revocation,
    AdministrationLibraryCheck administrationLibrary,
    TimeProvider clock,
    ILogger<CertificationAuthorityReachabilityWorkUnit> logger) : IDiscoveryWorkUnit
{
    /// <summary>
    /// The longest the round waits for one call to a Certification Authority: the enumeration, a
    /// Connect-Only Probe or an Administration Probe. Well above what a Certification Authority
    /// that is switched off or behind a firewall takes to fail by itself (the TCP connect retries
    /// and the endpoint mapper's hop), so that such a one is still reported with its own error. Not
    /// a setting, and not derived from the probe interval, which a test deployment may run far shorter.
    /// </summary>
    public static readonly TimeSpan CallDeadline = TimeSpan.FromSeconds(60);

    /// <summary>
    /// How long the discovery cycle may go without completing a probe round before its answers count
    /// as stale: three probe intervals plus three call deadlines, the longest a healthy round with one
    /// hung Certification Authority can take (the enumeration and both probes, one after another).
    /// </summary>
    public static TimeSpan RoundStalenessThreshold(TimeSpan probeInterval) => (3 * probeInterval) + (3 * CallDeadline);

    private const string ConnectOnly = "Connect-Only";
    private const string Administration = "Administration";
    private const string Enumeration = "Enumeration";

    // The calls abandoned at their deadline and not yet returned, by the kind of call and the
    // Certification Authority it went to.
    private readonly AbandonedCalls _abandoned = new(CallDeadline, clock);

    /// <inheritdoc/>
    public string Name => "Certification Authority reachability";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = clock.GetUtcNow();

        if (!WorkSchedule.IsDue(monitor.LastProbedAt, now, options.CurrentValue.CertificationAuthorityProbeInterval))
        {
            return BackgroundWorkUnitRun.NotDue;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await RefreshConfigurationStringsAsync(cancellationToken).ConfigureAwait(false);

        // All at once: a Certification Authority that is switched off or blackholed holds its probe
        // for the connect timeout, and must not make the others wait for their verdict behind it.
        // The round still records together, once the slowest has answered or failed.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        CertificationAuthorityReachability[] outcomes = await Task.WhenAll(
            catalog.CertificationAuthorities.Select(certificationAuthority => ProbeRoundAsync(certificationAuthority, now, cancellationToken)))
            .ConfigureAwait(false);

        monitor.Record(outcomes, now);

        return BackgroundWorkUnitRun.Ran;
    }

    // Named rather than typed: the Certification Authority's own namespace in this assembly
    // shadows the domain type of the same name.
    private async Task<CertificationAuthorityReachability> ProbeRoundAsync(
        Domain.Directory.CertificationAuthority certificationAuthority,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        CertificationAuthorityReachability outcome = await ProbeAsync(certificationAuthority, now, cancellationToken).ConfigureAwait(false);

        // Only a Certification Authority that was reached, and only while revocation is on: with
        // it off the administration interface is not looked at (ADR 0004). Nor is it on a host that
        // cannot load the administration library: no interface can be opened there, and the
        // condition is the host's, reported once rather than as every Certification Authority's
        // blocked port (ADR 0015).
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return revocation.CurrentValue.Enabled && outcome.IsReachable && !administrationLibrary.IsUnavailable
            ? await ProbeAdministrationAsync(outcome, cancellationToken).ConfigureAwait(false)
            : outcome;
    }

    /// <summary>
    /// One enumeration per round for every Certification Authority, rather than one per probe. A
    /// failure is not this round's verdict, and neither is one that misses its deadline: each probe
    /// resolves its own name and reports what it finds, from the previous round's map or from an
    /// enumeration of its own.
    /// </summary>
    private async Task RefreshConfigurationStringsAsync(CancellationToken cancellationToken)
    {
        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await WithinDeadlineAsync(
                Enumeration,
                async () =>
                {
                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    await certificationAuthorities.RefreshConfigurationStringsAsync(cancellationToken).ConfigureAwait(false);

                    return true;
                },
                // Stryker disable once String: the enumeration's TimeoutException is caught and dropped below; each probe reports its own deadline, so this text is never read
                since => string.Create(
                    CultureInfo.InvariantCulture,
                    $"The Certification Authorities were not enumerated within {CallDeadline.TotalSeconds} seconds; the call has been waiting since {since:u}."),
                returnedLate: (_, _) => { },
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
        }
    }

    /// <summary>
    /// Asks the administration interface revocation goes through for something harmless. It is a
    /// different path from the Connect-Only Probe's (RPC over named pipes on TCP 445, not DCOM), so
    /// one can be open while the other is blocked, and a failure here degrades the Certification
    /// Authority without taking it out of service: issuance does not use it.
    /// </summary>
    private async Task<CertificationAuthorityReachability> ProbeAdministrationAsync(
        CertificationAuthorityReachability outcome,
        CancellationToken cancellationToken)
    {
        string name = outcome.Name;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await WithinDeadlineAsync(
                $"{Administration}:{name}",
                async () =>
                {
                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    string configurationString = await certificationAuthorities
                        .GetConfigurationStringAsync(name, cancellationToken)
                        .ConfigureAwait(false);
                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    await certificationAuthorities.ProbeAdministrationAsync(configurationString, cancellationToken).ConfigureAwait(false);

                    return true;
                },
                since => string.Create(
                    CultureInfo.InvariantCulture,
                    $"The administration interface did not answer within {CallDeadline.TotalSeconds} seconds; the call has been waiting since {since:u}."),
                (elapsed, late) => Log.ReturnedLate(logger, Administration, name, elapsed, late),
                cancellationToken).ConfigureAwait(false);

            return outcome with { AdministrationProbed = true };
        }
        catch (AdministrationDeniedException exception)
        {
            // Reached, and answered with a refusal: a right missing on the Certification Authority,
            // not a path that is blocked, so the message does not send anyone to a firewall.
            Log.AdministrationDenied(logger, outcome.Name);

            // Stryker disable once Boolean: the monitor reads AdministrationProbed only when no failure is set
            return outcome with { AdministrationFailure = exception.Message, AdministrationDenied = true, AdministrationProbed = true };
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Log.AdministrationUnusable(logger, exception, outcome.Name);

            // Stryker disable once Boolean: the monitor reads AdministrationProbed only when no failure is set
            return outcome with { AdministrationFailure = exception.Message, AdministrationProbed = true };
        }
    }

    private async Task<CertificationAuthorityReachability> ProbeAsync(
        Domain.Directory.CertificationAuthority certificationAuthority,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        string name = certificationAuthority.Name;
        CertificationAuthorityProbe probe;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            probe = await WithinDeadlineAsync(
                $"{ConnectOnly}:{name}",
                async () =>
                {
                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    string configurationString = await certificationAuthorities
                        .GetConfigurationStringAsync(name, cancellationToken)
                        .ConfigureAwait(false);
                    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                    return await certificationAuthorities.ProbeAsync(configurationString, cancellationToken).ConfigureAwait(false);
                },
                since => string.Create(
                    CultureInfo.InvariantCulture,
                    $"The Certification Authority did not answer the Connect-Only Probe within {CallDeadline.TotalSeconds} seconds; the call has been waiting since {since:u}."),
                (elapsed, late) => Log.ReturnedLate(logger, ConnectOnly, name, elapsed, late),
                cancellationToken).ConfigureAwait(false);
        }
        catch (EnrollmentRefusedException exception)
        {
            // Reached, and an answer about this Certification Authority's own permission: logged at
            // every round for the same reason an unreachable one is.
            Log.Refused(logger, name, exception.Message);

            return CertificationAuthorityReachability.Refusal(name, now, exception.Message);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            // Logged at every round rather than only on the way down: a Certification Authority
            // that stays unreachable is the case an administrator is looking for in the log.
            Log.Unreachable(logger, exception, name);

            return CertificationAuthorityReachability.Unreachable(name, now, exception.Message);
        }

        if (probe.TemplatesUnreadable is string reason)
        {
            Log.TemplatesUnreadable(logger, name, reason);
        }

        return CertificationAuthorityReachability.Reached(
            name,
            now,
            certificationAuthority.CertificateTemplates.Select(template => template.Oid),
            probe.LoadedTemplates);
    }

    /// <summary>
    /// Makes <paramref name="call"/> as an <see cref="AbandonedCalls"/> call under <paramref name="key"/>,
    /// the kind of call and the Certification Authority it goes to, started now and given
    /// <see cref="CallDeadline"/>; the <see cref="TimeoutException"/> it throws is classified by the
    /// callers as any failure.
    /// </summary>
    private Task<T> WithinDeadlineAsync<T>(
        string key,
        Func<Task<T>> call,
        Func<DateTimeOffset, string> expired,
        Action<TimeSpan, TimeSpan> returnedLate,
        CancellationToken cancellationToken) =>
        _abandoned.CallAsync(key, clock.GetUtcNow(), call, expired, returnedLate, cancellationToken);

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "The {Probe} Probe to Certification Authority {CertificationAuthority} returned after {Elapsed}, {Late} past its deadline. " +
                "Its answer is discarded; the next round probes afresh.")]
        public static partial void ReturnedLate(ILogger logger, string probe, string certificationAuthority, TimeSpan elapsed, TimeSpan late);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Certification Authority {CertificationAuthority} could not be reached. A submission for a Certificate " +
                "Template it publishes will go to another Certification Authority publishing the same Certificate Template, or fail, until it is back.")]
        public static partial void Unreachable(ILogger logger, Exception exception, string certificationAuthority);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "The administration interface of Certification Authority {CertificationAuthority} could not be used. " +
                "Revocation is enabled and will fail there until it can: it goes over RPC on TCP port 445, which issuance does not use.")]
        public static partial void AdministrationUnusable(ILogger logger, Exception exception, string certificationAuthority);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Certification Authority {CertificationAuthority} answered and refused this ACME Server's identity its " +
                "administration interface: the identity lacks 'Issue and Manage Certificates' there. Revocation is enabled and " +
                "will fail there until the right is granted on the Certification Authority's Security tab (not 'Manage CA').")]
        public static partial void AdministrationDenied(ILogger logger, string certificationAuthority);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Certification Authority {CertificationAuthority} answered the Connect-Only Probe and refused to let this " +
                "ACME Server request certificates: {Reason} None of the Certificate Templates it publishes is served there " +
                "until a probe is answered again.")]
        public static partial void Refused(ILogger logger, string certificationAuthority, string reason);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Certification Authority {CertificationAuthority} answered the Connect-Only Probe, but the Certificate " +
                "Templates it has loaded could not be read: {Reason} The Certificate Templates the directory lists for it " +
                "are taken as they are until a probe reads them.")]
        public static partial void TemplatesUnreadable(ILogger logger, string certificationAuthority, string reason);
    }
}
