using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Server.Administration;

/// <summary>
/// What the last judgement of the issued keys found: the Servable Certificate Templates that no
/// longer accept the keys of unexpired certificates issued from them, as the Readiness Report's
/// <c>TemplateNoLongerAcceptsIssuedKeys</c> warnings and as Admin Events 6114 and 6115 (ADR 0012).
/// </summary>
/// <remarks>
/// One for the process. <see cref="IssuedKeysWorkUnit"/> judges each discovery view once, from the
/// Issuance Records, and reports here; the Readiness Report reads the warnings meanwhile. Before
/// the first judgement there is none.
/// </remarks>
public sealed class IssuedKeysMonitor(AdminConditionTrackers conditions)
{
    private readonly AdminConditionTracker _conditions = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.TemplateNoLongerAcceptsIssuedKeys);
    private volatile IReadOnlyList<TemplateSelectionWarning> _warnings = [];
    private DateTimeOffset? _judgedView;

    /// <summary>One warning per template the last judgement found.</summary>
    public IReadOnlyList<TemplateSelectionWarning> Warnings => _warnings;

    /// <summary>Whether the view read from Active Directory at <paramref name="view"/> has been judged.</summary>
    public bool HasJudged(DateTimeOffset view) => _judgedView == view;

    /// <summary>
    /// Records the judgement of one view: replaces the warnings, writes 6114 for every template
    /// found, and 6115 for every one the last judgement found and this one did not.
    /// </summary>
    /// <param name="view">When the view judged was read from Active Directory.</param>
    /// <param name="found">Every template found, with the Accounts holding its certificates.</param>
    /// <param name="now">When the judgement was made.</param>
    /// <param name="correlationId">The correlation identifier of the background run.</param>
    public void Judged(DateTimeOffset view, IReadOnlyList<IssuedKeysFinding> found, DateTimeOffset now, string correlationId)
    {
        _warnings = [.. found.Select(finding => finding.Refused.Warning(finding.Accounts.Count))];
        _conditions.Measured([.. found.Select(finding => FindingOf(finding, now, correlationId))]);
        _judgedView = view;
    }

    private static AdminConditionFound FindingOf(IssuedKeysFinding finding, DateTimeOffset now, string correlationId)
    {
        string template = finding.Refused.Template.Name;
        string condition = AdminEventDefinition.ConditionKey(nameof(AdminEvents.TemplateNoLongerAcceptsIssuedKeys), template);
        AdminConditionEvent raising = new(
            AdminEvents.TemplateNoLongerAcceptsIssuedKeys,
            correlationId,
            finding.Accounts,
            [
                template,
                finding.Refused.KeysText,
                AdminFieldValues.Number(finding.Refused.Certificates),
                AdminFieldValues.Number(finding.Accounts.Count),
            ]);
        AdminConditionEvent clearing = new(AdminEvents.TemplateAcceptsIssuedKeys, correlationId, finding.Accounts, [template]);

        return new AdminConditionFound(new AdminConditionFact(condition) { Since = now }, _ => raising, _ => clearing);
    }
}

/// <summary>A template that no longer accepts issued keys, with the Accounts holding those certificates.</summary>
/// <param name="Refused">The template, the keys and how many certificates hold them.</param>
/// <param name="Accounts">The Accounts, each once, in ordinal order.</param>
public sealed record IssuedKeysFinding(RefusedIssuedKeys Refused, IReadOnlyList<string> Accounts);
