using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// Turns client failures that persist into Admin Events: the same Account failing its Authorization
/// for the same Identifier, or being denied by a Certification Authority for the same Certificate
/// Template, as many times in a row as the deployment's threshold says: once, by default (ADR 0009,
/// ADR 0125).
/// </summary>
/// <remarks>
/// <para>
/// On an internal PKI the ACME clients are the organisation's own servers, and one that keeps
/// failing is heading for an outage. A terminal failure is retried only at the client's next run,
/// a day later for a daily job, so by default the first one is a condition; a deployment whose
/// monitoring alerts on every Warning may set a higher threshold, up to ten in a row. The condition
/// is raised at Warning with what an administrator needs to find the host: the Account, its key
/// thumbprint and the address its last verified request came from, the Identifier and the
/// Challenge type, or the Certificate Template, when the failures began, and the last error.
/// </para>
/// <para>
/// The condition clears, with a <see cref="Resolutions">resolution</see> that says why, at the
/// pair's next success; when its Account is deactivated, which is how a client retires itself; or
/// when the pair has not failed for <see cref="ForgetAfter"/>, as the background cycle measures,
/// so that a host retired without a word does not hold its condition for good.
/// </para>
/// <para>
/// A terminal failure is the one Audit Event 2004 records: an Authorization that failed for good,
/// never a single attempt. When the last one failed because the address policy refused every
/// address the Validation Target had, the condition is written as
/// <see cref="AdminEvents.ValidationTargetRefused"/>, whose remedy is the policy rather than the
/// client.
/// </para>
/// <para>
/// An Account holds at most <see cref="MaximumOpenConditionsPerAccount"/> conditions written singly;
/// beyond them one <see cref="AdminEvents.AccountFailuresPersist"/> counts them all, so that one
/// Account cannot fill the channel by failing for many names. The flood control's hourly cap stays
/// the safety net over all Accounts.
/// </para>
/// <para>
/// The counts live in memory, on each node, as the rate limits' do: a restart begins them again,
/// and in a farm a condition clears on the node that raised it, by that node's next success of the
/// pair or, at the latest, when it ages out. A pair that has not failed for
/// <see cref="ForgetAfter"/> is forgotten, so that the counts of names a client gave up on do not
/// accumulate. The other values are constants recorded in ADR 0009, not settings.
/// </para>
/// <para>
/// The threshold is read at every failure, so that a reload applies to counts already kept at the
/// pair's next failure. A pair that reached the threshold in force then stays a condition, written
/// singly or counted by the summary, until it clears as any condition does: a higher threshold
/// clears nothing, and a lower one raises nothing until the pair fails again (ADR 0125).
/// </para>
/// </remarks>
public sealed class ClientFailureMonitor
{
    /// <summary>How many conditions of one Account are written singly; beyond them, one event counts them.</summary>
    public const int MaximumOpenConditionsPerAccount = 10;

    /// <summary>How long a pair is remembered without failing again; its condition, if any, is cleared then as no longer seen.</summary>
    public static readonly TimeSpan ForgetAfter = TimeSpan.FromDays(30);

    /// <summary>How often the pairs to forget are looked for.</summary>
    public static readonly TimeSpan PruneInterval = TimeSpan.FromHours(1);

    private readonly AdminConditionTrackers _conditions;
    private readonly Func<int> _failuresInARow;
    private readonly AdminConditionTracker _pairs;
    private readonly AdminConditionTracker _summaries;
    private readonly Dictionary<string, AccountFailures> _accounts = new(StringComparer.Ordinal);

    /// <summary>Creates the monitor; one for the process.</summary>
    /// <param name="conditions">Keeps the count of each Account and Identifier or Certificate Template, and each Account's summary.</param>
    /// <param name="failuresInARow">
    /// How many terminal failures in a row of the same Account and Identifier, or Certificate
    /// Template, are a condition: the value in force, read at every failure.
    /// </param>
    public ClientFailureMonitor(AdminConditionTrackers conditions, Func<int> failuresInARow)
    {
        _failuresInARow = failuresInARow;

        // The counts span two trackers and the Accounts' own details, so every change to them is made
        // as one update of the trackers, which no tick that forgets pairs comes between.
        _conditions = conditions;
        _pairs = conditions.Track(
            AdminConditionPolicy.ForgetAfter(ForgetAfter, PruneInterval),
            StringComparer.Ordinal,
            AdminEvents.ValidationFailing,
            AdminEvents.ValidationTargetRefused,
            AdminEvents.CertificationAuthorityDenying);
        _summaries = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.AccountFailuresPersist);
        _pairs.ScopeForgotten += accountId => Settle(accountId, Resolutions.NoLongerSeen, CorrelationContext.None);
    }

    /// <summary>Why a condition of this monitor ended: the <see cref="AdminFieldNames.Resolution"/> of events 6603 and 6605.</summary>
    public static class Resolutions
    {
        /// <summary>The pair succeeded: an Authorization became valid, or a certificate was issued.</summary>
        public const string Succeeded = "Succeeded";

        /// <summary>The pair has not failed for <see cref="ForgetAfter"/>, and is forgotten.</summary>
        public const string NoLongerSeen = "NoLongerSeen";

        /// <summary>The Account was deactivated, and its counts are forgotten.</summary>
        public const string AccountDeactivated = "AccountDeactivated";
    }

    /// <summary>
    /// Notes the address an Account's verified request came from, for the events that name it.
    /// Kept only for an Account with failures counted: the request that follows a failure, a new
    /// Order or Challenge, comes before the failure that would raise a condition.
    /// </summary>
    public void NoteSourceAddress(string accountId, string sourceAddress)
    {
        _conditions.Atomically(() => NoteSourceAddressAtomically(accountId, sourceAddress));
    }

    /// <summary>Counts an Authorization that failed for good, and raises its condition once the failures in a row reach the threshold.</summary>
    /// <param name="accountId">The Account the Authorization belongs to.</param>
    /// <param name="accountThumbprint">The thumbprint of the Account's key.</param>
    /// <param name="identifier">The Identifier the Authorization is for.</param>
    /// <param name="challengeType">The type of the Challenge whose attempt failed it.</param>
    /// <param name="error">The error the Challenge carries.</param>
    /// <param name="targetRefused">Whether the address policy refused every address the Validation Target had.</param>
    /// <param name="correlationId">The correlation identifier of the attempt.</param>
    public void ValidationFailed(
        string accountId,
        string accountThumbprint,
        Identifier identifier,
        string challengeType,
        ChallengeError error,
        bool targetRefused,
        string correlationId) =>
        Fail(accountId, accountThumbprint, identifier.Canonical, identifier.Canonical, AdminFieldValues.NotApplicable, (account, pair) =>
            new AdminConditionEvent(
                targetRefused ? AdminEvents.ValidationTargetRefused : AdminEvents.ValidationFailing,
                correlationId,
                [],
                [
                    accountId,
                    accountThumbprint,
                    account.SourceAddress,
                    identifier.Canonical,
                    challengeType,
                    AdminFieldValues.Number(pair.Occurrences),
                    error.Type,
                    error.Detail,
                ]));

    /// <summary>Clears the condition of an Account and Identifier whose Authorization a Challenge has just proved.</summary>
    public void ValidationSucceeded(string accountId, Identifier identifier, string correlationId) =>
        Succeed(accountId, identifier.Canonical, correlationId);

    /// <summary>Counts a request a Certification Authority denied, and raises its condition once the failures in a row reach the threshold.</summary>
    /// <param name="accountId">The Account whose Order it was.</param>
    /// <param name="accountThumbprint">The thumbprint of the Account's key.</param>
    /// <param name="certificationAuthority">The Certification Authority that denied it.</param>
    /// <param name="certificateTemplate">The Certificate Template's <c>cn</c>.</param>
    /// <param name="certificateTemplateOid">The Certificate Template's OID, which the condition is kept by.</param>
    /// <param name="reason">What the Certification Authority said.</param>
    /// <param name="correlationId">The correlation identifier of the finalize request.</param>
    public void CertificationAuthorityDenied(
        string accountId,
        string accountThumbprint,
        string certificationAuthority,
        string certificateTemplate,
        string certificateTemplateOid,
        string reason,
        string correlationId) =>
        Fail(accountId, accountThumbprint, TemplateSubject(certificateTemplateOid), AdminFieldValues.NotApplicable, certificateTemplate, (account, pair) =>
            new AdminConditionEvent(
                AdminEvents.CertificationAuthorityDenying,
                correlationId,
                [],
                [
                    accountId,
                    accountThumbprint,
                    account.SourceAddress,
                    certificationAuthority,
                    certificateTemplate,
                    AdminFieldValues.Number(pair.Occurrences),
                    reason,
                ]));

    /// <summary>Clears the condition of an Account and Certificate Template that has just been issued a certificate.</summary>
    public void CertificateIssued(string accountId, string certificateTemplateOid, string correlationId) =>
        Succeed(accountId, TemplateSubject(certificateTemplateOid), correlationId);

    /// <summary>The condition key of one Account and Identifier or Certificate Template.</summary>
    public static string ConditionOf(string accountId, string subject) => AdminEventDefinition.ConditionKey("ClientFailure", accountId, subject);

    /// <summary>The condition key of an Account's summary.</summary>
    public static string SummaryConditionOf(string accountId) => AdminEventDefinition.ConditionKey("AccountFailures", accountId);

    /// <summary>The subject a Certificate Template's denials are counted under: its OID, which never changes.</summary>
    public static string TemplateSubject(string certificateTemplateOid) => "template:" + certificateTemplateOid;

    private void Fail(
        string accountId,
        string accountThumbprint,
        string subject,
        string identifier,
        string certificateTemplate,
        Func<AccountFailures, AdminConditionEpisode, AdminConditionEvent> describe)
    {
        _conditions.Atomically(() => FailAtomically(accountId, accountThumbprint, subject, identifier, certificateTemplate, describe));
    }

    private void Succeed(string accountId, string subject, string correlationId)
    {
        _conditions.Atomically(() => SucceedAtomically(accountId, subject, correlationId));
    }

    /// <summary>
    /// Clears every condition of an Account that has just been deactivated, and forgets its counts:
    /// a deactivated Account can neither fail nor succeed again.
    /// </summary>
    /// <param name="accountId">The Account deactivated.</param>
    /// <param name="correlationId">The correlation identifier of the deactivation request.</param>
    public void AccountDeactivated(string accountId, string correlationId)
    {
        _conditions.Atomically(() => AccountDeactivatedAtomically(accountId, correlationId));
    }

    private void NoteSourceAddressAtomically(string accountId, string sourceAddress)
    {
        if (_accounts.TryGetValue(accountId, out AccountFailures? account) && sourceAddress.Length > 0)
        {
            account.SourceAddress = sourceAddress;
        }
    }

    private void FailAtomically(
        string accountId,
        string accountThumbprint,
        string subject,
        string identifier,
        string certificateTemplate,
        Func<AccountFailures, AdminConditionEpisode, AdminConditionEvent> describe)
    {
        _pairs.Tick();

        if (!_accounts.TryGetValue(accountId, out AccountFailures? account))
        {
            account = new AccountFailures();
            _accounts[accountId] = account;
        }

        string condition = ConditionOf(accountId, subject);
        // Stryker disable once NullCoalescing: the key is made of what the pair is about, the Identifier's canonical form or the Certificate Template's OID, whose cn cannot change, so a new Pair equals the one kept
        Pair about = account.Pairs.GetValueOrDefault(condition) ?? new Pair(identifier, certificateTemplate);
        account.Pairs[condition] = about;

        int failuresInARow = _failuresInARow();

        // A pair that is a condition stays one whatever the threshold is now: a tracker clears a
        // raised condition its producer no longer describes, and a higher threshold clears nothing.
        // One held in the summary is written singly once a slot is free, as before the change.
        AdminConditionEpisode pair = _pairs.Occurred(
            new AdminConditionFact(condition) { Scope = accountId },
            pair => pair.Raised
                || ((pair.Occurrences >= failuresInARow || account.Conditions.Contains(condition)) && RaisedSingly(accountId) < MaximumOpenConditionsPerAccount)
                ? describe(account, pair)
                : null,
            _ => Cleared(accountId, about, Resolutions.NoLongerSeen, CorrelationContext.None));

        if (pair.Occurrences >= failuresInARow)
        {
            account.Conditions.Add(condition);
        }

        if (!account.Conditions.Contains(condition) || pair.Raised)
        {
            return;
        }

        _summaries.Present(
            new AdminConditionFact(SummaryConditionOf(accountId)),
            _ => new AdminConditionEvent(
                AdminEvents.AccountFailuresPersist,
                CorrelationContext.None,
                [accountId],
                [accountId, accountThumbprint, account.SourceAddress, AdminFieldValues.Number(OpenConditions(accountId))]),
            _ => SummaryCleared(accountId, Resolutions.NoLongerSeen, CorrelationContext.None));
    }

    private void SucceedAtomically(string accountId, string subject, string correlationId)
    {
        _pairs.Tick();

        string condition = ConditionOf(accountId, subject);

        if (!_accounts.TryGetValue(accountId, out AccountFailures? account) || !account.Pairs.Remove(condition, out Pair? about))
        {
            return;
        }

        _pairs.Absent(condition, _ => Cleared(accountId, about, Resolutions.Succeeded, correlationId));
        Settle(accountId, Resolutions.Succeeded, correlationId);
    }

    private void AccountDeactivatedAtomically(string accountId, string correlationId)
    {
        if (!_accounts.Remove(accountId, out AccountFailures? account))
        // Stryker disable once Block,Statement: an Account with nothing counted has no pair and no summary in the trackers, so ending them finds nothing
        {
            return;
        }

        _pairs.AbsentScope(accountId, pair => Cleared(accountId, account.Pairs[pair.Condition], Resolutions.AccountDeactivated, correlationId));
        EndSummaryIfDown(accountId, Resolutions.AccountDeactivated, correlationId);
    }

    /// <summary>
    /// After pairs of an Account ended: clears its summary once it is down to as many conditions as
    /// are written singly, and forgets the Account once it has no pair left.
    /// </summary>
    private void Settle(string accountId, string resolution, string correlationId)
    {
        EndSummaryIfDown(accountId, resolution, correlationId);

        AccountFailures account = _accounts[accountId];
        HashSet<string> counted = [.. _pairs.EpisodesOf(accountId).Select(pair => pair.Condition)];
        account.Pairs.Keys.Where(condition => !counted.Contains(condition)).ToList().ForEach(condition => account.Pairs.Remove(condition));
        account.Conditions.IntersectWith(counted);

        if (account.Pairs.Count is 0)
        {
            _accounts.Remove(accountId);
        }
    }

    /// <summary>Clears the Account's summary once it is down to as many conditions as are written singly.</summary>
    private void EndSummaryIfDown(string accountId, string resolution, string correlationId)
    {
        if (OpenConditions(accountId) <= MaximumOpenConditionsPerAccount)
        {
            _summaries.Absent(SummaryConditionOf(accountId), _ => SummaryCleared(accountId, resolution, correlationId));
        }
    }

    private static AdminConditionEvent Cleared(string accountId, Pair about, string resolution, string correlationId) =>
        new(AdminEvents.ClientFailureCleared, correlationId, [], [accountId, about.Identifier, about.CertificateTemplate, resolution]);

    private AdminConditionEvent SummaryCleared(string accountId, string resolution, string correlationId) =>
        new(
            AdminEvents.AccountFailuresCleared,
            correlationId,
            [accountId],
            [accountId, AdminFieldValues.Number(OpenConditions(accountId)), resolution]);

    /// <summary>How many of the Account's pairs have failed often enough to be a condition, written singly or not.</summary>
    private int OpenConditions(string accountId) => _pairs.EpisodesOf(accountId).Count(pair => _accounts[accountId].Conditions.Contains(pair.Condition));

    /// <summary>How many of the Account's conditions are written singly.</summary>
    private int RaisedSingly(string accountId) => _pairs.EpisodesOf(accountId).Count(pair => pair.Raised);

    /// <summary>What is kept of one Account beside its counts.</summary>
    private sealed class AccountFailures
    {
        public string SourceAddress { get; set; } = AdminFieldValues.NotApplicable;

        /// <summary>What each counted pair is about, by its condition key.</summary>
        public Dictionary<string, Pair> Pairs { get; } = new(StringComparer.Ordinal);

        /// <summary>
        /// The condition keys of the pairs that reached the threshold in force at one of their
        /// failures, and are a condition until they clear, whatever the threshold is now.
        /// </summary>
        public HashSet<string> Conditions { get; } = new(StringComparer.Ordinal);
    }

    /// <summary>What one Account and Identifier or Certificate Template pair is about, as its events name it.</summary>
    private sealed record Pair(string Identifier, string CertificateTemplate);
}
