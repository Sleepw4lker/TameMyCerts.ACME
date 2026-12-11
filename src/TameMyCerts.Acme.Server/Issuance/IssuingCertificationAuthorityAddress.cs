using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Where the Certification Authority that issued a certificate is asked now, for a revocation or a
/// download: found by the name on its Issuance Record among the Certification Authorities ADCS
/// lists today, as the console and certutil find a CA, and not by the host it was on at issuance
/// (ADR 0022).
/// </summary>
/// <remarks>
/// A Certification Authority moved to another host keeps its name, its key and its restored
/// database, and only its configuration string changes. The stored one is the answer when ADCS
/// lists no Certification Authority of that name, and is never rewritten, so a move that is undone
/// or a name that disappears from the directory for a while costs nothing.
/// </remarks>
public sealed partial class IssuingCertificationAuthorityAddress(
    ICertificationAuthorityClient certificationAuthority,
    ILogger<IssuingCertificationAuthorityAddress> logger)
{
    /// <summary>The configuration string to address the Certification Authority that issued this certificate by now.</summary>
    /// <param name="record">The Issuance Record of the certificate.</param>
    public async Task<string> ResolveAsync(IssuanceRecord record)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<string> current = await certificationAuthority
            .FindConfigurationStringsAsync(record.CertificationAuthorityName, CancellationToken.None)
            .ConfigureAwait(false);
        string resolved = record.CurrentConfigurationString(current);

        if (!string.Equals(resolved, record.ConfigurationString, StringComparison.Ordinal))
        {
            Log.Moved(
                logger,
                record.CertificationAuthorityName,
                record.SerialNumber,
                record.ConfigurationString,
                resolved,
                current.Count);
        }

        return resolved;
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Certification Authority {CertificationAuthority}, which issued certificate {SerialNumber} at " +
                "{StoredConfigurationString}, is now listed at {ConfigurationString} ({Listed} listed under that name), and is " +
                "asked there. The Issuance Record keeps the address it was issued at.")]
        public static partial void Moved(
            ILogger logger,
            string certificationAuthority,
            string serialNumber,
            string storedConfigurationString,
            string configurationString,
            int listed);
    }
}
