using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Composition;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Reads the certificate this host's HTTPS binding presents for <c>Acme:BaseUrl</c> every
/// <see cref="Interval"/>, and writes Admin Event 6531 while it expires within
/// <see cref="ExpiryWarning"/>, written again daily, 6533 once it has expired, and 6532 once the
/// certificate the binding presents no longer expires within <see cref="ExpiryWarning"/>: another
/// one, or the same once the clock has been set back (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// The condition is kept by host name and thumbprint, so that each certificate is a condition of
/// its own: when the binding presents another one, the old one's condition is cleared with 6532
/// at once, carrying the <c>Since</c> of its own 6531, and a replacement that also expires within
/// <see cref="ExpiryWarning"/> raises its own 6531 at once, naming it, rather than waiting for the
/// daily repeat under the old one's key.
/// </para>
/// <para>
/// Thirty days, not the fourteen at which autoenrollment begins renewing with the recommended
/// template: the warning comes before renewal is due, so that a renewal that never starts, or a
/// renewed certificate that is never bound, is seen with two weeks still to act. A binding that
/// cannot be read fails the unit, which the Readiness Report names under <c>backgroundWork</c>
/// once it keeps failing; the condition stays as it was meanwhile.
/// </para>
/// </remarks>
public sealed class HttpsCertificateWorkUnit(
    IHttpsCertificateReader reader,
    IOptions<AcmeServerOptions> server,
    AdminConditionTrackers conditions,
    CorrelationContext correlation,
    TimeProvider clock) : IBackgroundWorkUnit
{
    /// <summary>How long before its expiry the certificate is reported. Not a setting.</summary>
    public static readonly TimeSpan ExpiryWarning = TimeSpan.FromDays(30);

    /// <summary>How often the binding is read. A certificate is renewed over days; an hour is prompt enough.</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    /// <summary>The prefix of the condition's key; the host name, a slash and the thumbprint follow.</summary>
    public const string Condition = ConditionName + "/";

    private const string ConditionName = "HttpsCertificateExpiry";

    private readonly AdminConditionTracker _conditions = conditions.Track(
        AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceReportedOnceWritten),
        StringComparer.Ordinal,
        AdminEvents.HttpsCertificateExpiring,
        AdminEvents.HttpsCertificateExpired);
    private DateTimeOffset? _lastReadAt;

    /// <inheritdoc/>
    public string Name => "HTTPS certificate expiry";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = clock.GetUtcNow();

        if (!WorkSchedule.IsDue(_lastReadAt, now, Interval))
        {
            return BackgroundWorkUnitRun.NotDue;
        }

        _lastReadAt = now;
        Uri baseUrl = new(server.Value.BaseUrl, UriKind.Absolute);
        string hostName = baseUrl.IdnHost;

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        HttpsCertificate certificate = await reader.ReadAsync(baseUrl, cancellationToken).ConfigureAwait(false);
        DateTimeOffset expiresAt = new(certificate.NotAfter, TimeSpan.Zero);
        string notAfter = EventFieldValues.Timestamp(certificate.NotAfter);
        string condition = AdminEventDefinition.ConditionKey(ConditionName, hostName, certificate.Thumbprint);
        bool withinWarning = expiresAt - now <= ExpiryWarning;

        string correlationId = correlation.Current;
        AdminConditionEvent renewed = new(AdminEvents.HttpsCertificateRenewed, correlationId, [], [hostName, certificate.Thumbprint, notAfter]);

        // Every certificate the binding presented before and no longer does is over, and so is the
        // one it presents once it is no longer within the warning, as after the clock was set back.
        foreach (string ended in _conditions.Conditions.Where(active => !withinWarning || active != condition))
        {
            _conditions.Absent(ended, _ => renewed);
        }

        if (withinWarning)
        {
            // Expired is the same condition grown worse: the flood control writes the Error at once.
            _conditions.Present(
                new AdminConditionFact(condition) { Since = expiresAt - ExpiryWarning },
                _ => new AdminConditionEvent(
                    expiresAt <= now ? AdminEvents.HttpsCertificateExpired : AdminEvents.HttpsCertificateExpiring,
                    correlationId,
                    [],
                    [hostName, certificate.Thumbprint, notAfter]),
                _ => renewed);
        }

        return BackgroundWorkUnitRun.Ran;
    }
}
