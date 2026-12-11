using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Retention;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Discards the cached chains that have outlived their configured period (ADR 0022): the cached
/// certificate is the largest part of an issuance's footprint, and the Certification Authority
/// holds every certificate it issued for good. The Chain Certificates stay: they are stored once
/// for every chain, and are never swept (ADR 0021).
/// </summary>
/// <remarks>
/// Batched and oldest first (ADR 0021), so that a backlog after an outage is worked off a cycle
/// at a time and no long transaction is ever held. Each cached chain is a row of its own, deleted
/// whole, in the order the table is clustered on, so that the pages the batch held empty and the
/// engine gives them back (ADR 0022). The read never discards anything: a cache past its time is
/// served until this sweep has run. In a farm it runs on one node at a time
/// (<see cref="IFarmExclusiveWorkUnit"/>).
/// </remarks>
public sealed partial class CertificateCacheExpiryWorkUnit(
    IssuanceRecordStore records,
    TimeProvider clock,
    IOptionsMonitor<RetentionOptions> retention,
    ILogger<CertificateCacheExpiryWorkUnit> logger) : IFarmExclusiveWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Certificate cache expiry";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int discarded = await records
            .DeleteCachedChainsDueBeforeAsync(clock.GetUtcNow().UtcDateTime, IssuanceRecordStore.CachedChainBatchSize, cancellationToken)
            .ConfigureAwait(false);

        if (discarded is not 0)
        {
            Log.ChainsDiscarded(logger, discarded, retention.CurrentValue.CertificateChainCache);
        }

        return BackgroundWorkUnitRun.Ran;
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Debug,
            Message = "Discarded {Count} cached certificate chains whose period had run out (Acme:Retention:CertificateChainCache, " +
                "now {CertificateChainCache}); the Certification Authority answers for those certificates from here on.")]
        public static partial void ChainsDiscarded(ILogger logger, int count, TimeSpan certificateChainCache);
    }
}
