using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Server.Issuance;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Looks at the Request Agent Certificates every background cycle, in the view discovery last
/// built, and writes Admin Events 6520 to 6526, and 6528 for a replaced certificate, for what an
/// administrator must do about them (ADR 0009, ADR 0042). The Readiness Report shows the same facts to whoever asks.
/// </summary>
/// <remarks>
/// <para>
/// Three conditions, each kept by its own key:
/// </para>
/// <list type="bullet">
/// <item>A certificate in use that expires within <see cref="HealthOptions.RequestAgentCertificateExpiryWarning"/>,
/// one condition per certificate: a Warning, written again daily while it lasts, and an Error once it has
/// expired and no other certificate signs in its place. It clears once no template it signed for still
/// waits on it.</item>
/// <item>A newer certificate passed over because its private key cannot be read, one condition per
/// newer certificate: an Error, since the next renewal of the one in use fails the same way.</item>
/// <item>The store that could not be read while a template requires a signature: an Error.</item>
/// </list>
/// <para>
/// Nothing is measured here: discovery reads the store at every refresh, and this reads what it found.
/// A signature that fails at finalize is the fourth condition, raised where it happens
/// (<see cref="RequestAgentSigningConditions"/>). It clears here when discovery no longer selects
/// that certificate for any template that demands a signature, since a replaced certificate never
/// signs again.
/// </para>
/// </remarks>
public sealed class RequestAgentCertificateWorkUnit(
    ICertificationAuthorityCatalog catalog,
    AdminConditionTrackers conditions,
    RequestAgentSigningConditions signing,
    IOptionsMonitor<HealthOptions> options,
    CorrelationContext correlation,
    TimeProvider clock) : IBackgroundWorkUnit
{
    /// <summary>The prefix of the expiry condition's key; the certificate's thumbprint follows.</summary>
    public const string ExpiryCondition = ExpiryConditionName + "/";

    /// <summary>The prefix of the unreadable key's condition; the passed-over certificate's thumbprint follows.</summary>
    public const string KeyUnreadableCondition = nameof(AdminEvents.RequestAgentCertificateKeyUnreadable) + "/";

    /// <summary>The key of the unreadable store's condition.</summary>
    public const string StoreCondition = nameof(AdminEvents.RequestAgentCertificateStoreUnreadable);

    private const string ExpiryConditionName = "RequestAgentCertificateExpiry";

    private readonly AdminConditionTracker _expiry = conditions.Track(
        AdminConditionPolicy.ClearOnAbsence,
        StringComparer.Ordinal,
        AdminEvents.RequestAgentCertificateExpiring,
        AdminEvents.RequestAgentCertificateExpired);

    private readonly AdminConditionTracker _keys = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.RequestAgentCertificateKeyUnreadable);
    private readonly AdminConditionTracker _store = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.RequestAgentCertificateStoreUnreadable);

    // What each certificate in its warning window was last seen to be: when it expires, and the
    // Published Templates it signed for, so that it can still be reported once nothing selects it.
    private readonly Dictionary<string, (DateTime NotAfter, IReadOnlyList<string> Templates)> _expiring = new(StringComparer.Ordinal);

    /// <inheritdoc/>
    public string Name => "Request Agent Certificates";

    /// <inheritdoc/>
    public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = clock.GetUtcNow();
        string correlationId = correlation.Current;

        // One view for the run, so that the store's failure is the one that left its templates unsigned.
        DiscoveryView view = catalog.DiscoveryView;
        List<(string Label, RequestAgentSignatureRequirement Signature)> demanding =
        [
            .. view.CertificationAuthorities.SelectMany(certificationAuthority => certificationAuthority.CertificateTemplates
                .Where(template => template.RequestAgentSignature.IsDemanded)
                .Select(template => ($"{certificationAuthority.Name}/{template.Name}", template.RequestAgentSignature))),
        ];

        JudgeExpiry(demanding, now, options.CurrentValue.RequestAgentCertificateExpiryWarning, correlationId);
        JudgeKeys(demanding, now, correlationId);
        JudgeStore(demanding.Count > 0, view.RequestAgentStoreFailure, now, correlationId);
        signing.Selected(
            demanding
                .Select(entry => entry.Signature.Certificate.Selected?.Thumbprint)
                .OfType<string>()
                .ToHashSet(StringComparer.Ordinal),
            correlationId);

        return Task.FromResult(BackgroundWorkUnitRun.Ran);
    }

    private void JudgeExpiry(
        List<(string Label, RequestAgentSignatureRequirement Signature)> demanding,
        DateTimeOffset now,
        TimeSpan warning,
        string correlationId)
    {
        HashSet<string> raised = new(StringComparer.Ordinal);

        foreach (IGrouping<string, (string Label, RequestAgentCertificateChoice Choice)> inUse in demanding
            .Where(entry => entry.Signature.Certificate.Selected is not null)
            .Select(entry => (entry.Label, Choice: entry.Signature.Certificate))
            .GroupBy(entry => entry.Choice.Selected!.Thumbprint, StringComparer.Ordinal))
        {
            // Stryker disable once Linq: a group is never empty, so First and FirstOrDefault take the same entry
            RequestAgentCertificateChoice choice = inUse.First().Choice;

            if (!choice.IsExpiringWithin(now.UtcDateTime, warning))
            {
                continue;
            }

            RequestAgentCertificate certificate = choice.Selected!;

            _expiring[inUse.Key] = (certificate.NotAfter, [.. inUse.Select(entry => entry.Label)]);
            RaiseExpiry(inUse.Key, now, warning, correlationId);
            raised.Add(inUse.Key);
        }

        HashSet<string> unsigned = [.. demanding.Where(entry => entry.Signature.Certificate.Selected is null).Select(entry => entry.Label)];

        foreach (string condition in _expiry.Conditions)
        {
            string thumbprint = condition[ExpiryCondition.Length..];

            if (raised.Contains(thumbprint))
            {
                continue;
            }

            (DateTime notAfter, IReadOnlyList<string> templates) = _expiring[thumbprint];

            // Expired, and a template it signed for has no other certificate to sign with: nothing has
            // replaced it there. A template that no longer demands a signature, or is gone, waits on nothing.
            bool stillAwaited = notAfter <= now.UtcDateTime && templates.Any(unsigned.Contains);

            if (stillAwaited)
            {
                RaiseExpiry(thumbprint, now, warning, correlationId);
            }
            else
            {
                // Stryker disable once Statement: an entry is read only while its condition is held, and is written again before the condition is raised again, so a stale one changes no answer; it only stays in memory
                _expiring.Remove(thumbprint);
                _expiry.Absent(condition, _ => ExpiryCleared(thumbprint, correlationId));
            }
        }
    }

    private void RaiseExpiry(string thumbprint, DateTimeOffset now, TimeSpan warning, string correlationId)
    {
        (DateTime notAfter, IReadOnlyList<string> templates) = _expiring[thumbprint];
        DateTimeOffset expiresAt = new(notAfter, TimeSpan.Zero);
        string condition = AdminEventDefinition.ConditionKey(ExpiryConditionName, thumbprint);

        _expiry.Present(
            new AdminConditionFact(condition) { Since = expiresAt - warning },
            _ => new AdminConditionEvent(
                expiresAt <= now ? AdminEvents.RequestAgentCertificateExpired : AdminEvents.RequestAgentCertificateExpiring,
                correlationId,
                [],
                [thumbprint, EventFieldValues.Timestamp(notAfter), string.Join("; ", templates)]),
            _ => ExpiryCleared(thumbprint, correlationId));
    }

    private static AdminConditionEvent ExpiryCleared(string thumbprint, string correlationId) =>
        new(AdminEvents.RequestAgentCertificateExpiryCleared, correlationId, [], [thumbprint]);

    private void JudgeKeys(
        List<(string Label, RequestAgentSignatureRequirement Signature)> demanding,
        DateTimeOffset now,
        string correlationId)
    {
        HashSet<string> raised = new(StringComparer.Ordinal);

        foreach ((RequestAgentCertificate newer, RequestAgentCertificate inUse) in demanding
            .Select(entry => entry.Signature.Certificate)
            .Where(choice => choice is { NewerWithUnreadableKey: not null, Selected: not null })
            .Select(choice => (choice.NewerWithUnreadableKey!, choice.Selected!))
            .DistinctBy(pair => pair.Item1.Thumbprint, StringComparer.Ordinal))
        {
            string condition = AdminEventDefinition.ConditionKey(nameof(AdminEvents.RequestAgentCertificateKeyUnreadable), newer.Thumbprint);

            // Stryker disable once Initializer: not strictly equivalent; the tracker dates a new condition by the same clock, read again with nothing but memory read since this run began, and Since is written to the second
            _keys.Present(
                new AdminConditionFact(condition) { Since = now },
                _ => new AdminConditionEvent(AdminEvents.RequestAgentCertificateKeyUnreadable, correlationId, [], [newer.Thumbprint, inUse.Thumbprint]),
                _ => KeyReadable(condition, correlationId));
            raised.Add(condition);
        }

        foreach (string condition in _keys.Conditions.Except(raised, StringComparer.Ordinal))
        {
            _keys.Absent(condition, _ => KeyReadable(condition, correlationId));
        }
    }

    private static AdminConditionEvent KeyReadable(string condition, string correlationId) =>
        new(AdminEvents.RequestAgentCertificateKeyReadable, correlationId, [], [condition[KeyUnreadableCondition.Length..]]);

    private void JudgeStore(bool signatureDemanded, string? storeFailure, DateTimeOffset now, string correlationId)
    {
        AdminConditionEvent readable = new(AdminEvents.RequestAgentCertificateStoreReadable, correlationId, [], []);

        if (signatureDemanded && storeFailure is string reason)
        {
            // Stryker disable once Initializer: not strictly equivalent; the tracker dates a new condition by the same clock, read again with nothing but memory read since this run began, and Since is written to the second
            _store.Present(
                new AdminConditionFact(StoreCondition) { Since = now },
                _ => new AdminConditionEvent(AdminEvents.RequestAgentCertificateStoreUnreadable, correlationId, [], [reason]),
                _ => readable);
        }
        else
        {
            _store.Absent(StoreCondition, _ => readable);
        }
    }
}
