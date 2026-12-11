using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Server.Administration;

/// <summary>
/// Judges each discovery view once, at the first background cycle after the refresh that put it in
/// place: which Servable Certificate Templates no longer accept the keys of unexpired certificates
/// issued from them, read from the Issuance Records (ADR 0012). Reports to
/// <see cref="IssuedKeysMonitor"/>.
/// </summary>
/// <remarks>
/// Two reads. The unexpired certificates that were neither revoked nor replaced are counted by
/// template OID and kind of key, one range of the index on the expiry grouped into a few rows; only
/// for a template that refuses one of those kinds are its Accounts read. A refresh puts a view in
/// place every <c>Acme:Discovery:RefreshInterval</c>, so the judgement follows both a template
/// edited in the directory and certificates expiring, within one interval. A read that fails is the
/// unit's failure, and the next cycle judges the view again.
/// </remarks>
public sealed class IssuedKeysWorkUnit(
    IssuanceRecordStore records,
    ProfileCatalog profiles,
    IssuedKeysMonitor monitor,
    CorrelationContext correlation,
    TimeProvider clock) : IBackgroundWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Issued keys";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        // One view for the run: the time it was read and its templates are those of the same refresh,
        // and a view put in place meanwhile is judged at the next cycle.
        DiscoveryView judged = profiles.Current;

        if (judged.LastRefreshedAt is not DateTimeOffset view || monitor.HasJudged(view))
        {
            return BackgroundWorkUnitRun.NotDue;
        }

        DateTimeOffset now = clock.GetUtcNow();

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<IssuedKeyCount> issued = await records.UnexpiredKeyCountsAsync(now.UtcDateTime, cancellationToken).ConfigureAwait(false);
        List<IssuedKeysFinding> found = [];

        foreach (RefusedIssuedKeys refused in IssuedKeysNoLongerAccepted.Find(judged.ServableTemplates, issued))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            IReadOnlyList<string> accounts = await records
                .AccountsHoldingAsync(refused.Template.Oid, refused.Keys, now.UtcDateTime, cancellationToken)
                .ConfigureAwait(false);

            found.Add(new IssuedKeysFinding(refused, accounts));
        }

        monitor.Judged(view, found, now, correlation.Current);

        return BackgroundWorkUnitRun.Ran;
    }
}
