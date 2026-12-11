using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>
/// What each Certification Authority answered, and how that is laid over the directory's view
/// (ADR 0061): a Refusal and a Certificate Template not loaded take from Servability; not having
/// answered at all takes nothing.
/// </summary>
public sealed class CertificationAuthorityReachabilityMonitorTests
{
    private static readonly DateTimeOffset s_now = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    private readonly FakeAuditSink _audit = new();
    private readonly RecordingLogger<CertificationAuthorityReachabilityMonitor> _log = new();
    private readonly CertificationAuthorityReachabilityMonitor _monitor;

    public CertificationAuthorityReachabilityMonitorTests() =>
        _monitor = new(_audit, new CorrelationContext(NullLogger<CorrelationContext>.Instance), _log, TimeProvider.System);

    private static CertificationAuthority Authority(string name, params string[] templates) =>
        new(name, EnrollPermitted: true, [.. templates.Select(template => TestTemplates.Servable(template))]);

    private static HashSet<string> Loaded(params string[] oids) => new(oids, StringComparer.Ordinal);

    [Fact]
    public void Every_change_is_announced()
    {
        int changes = 0;
        _monitor.Changed += (_, _) => changes++;

        _monitor.Record([CertificationAuthorityReachability.Reached("CONTOSO-CA", s_now, [], loaded: null)], s_now);
        _monitor.MarkUnreachable("CONTOSO-CA", s_now, "The RPC server is unavailable.");
        _monitor.MarkRefused("CONTOSO-CA", s_now, "Denied.");

        Assert.Equal(3, changes);
        Assert.Equal(s_now, _monitor.LastProbedAt);
    }

    [Fact]
    public void An_outage_and_a_failing_administration_interface_are_dated_from_when_they_were_first_found()
    {
        DateTimeOffset later = s_now.AddMinutes(1);

        _monitor.Record(
            [
                CertificationAuthorityReachability.Unreachable("CONTOSO-CA", s_now, "The RPC server is unavailable."),
                CertificationAuthorityReachability.Reached("CONTOSO-CA2", s_now, [], loaded: null) with { AdministrationFailure = "Access is denied.", AdministrationProbed = true },
            ],
            s_now);
        _monitor.MarkUnreachable("CONTOSO-CA", later, "The RPC server is unavailable.");

        Assert.Equal(s_now, _monitor.UnreachableSince("CONTOSO-CA"));
        Assert.Null(_monitor.UnreachableSince("CONTOSO-CA2"));
        Assert.Equal(s_now, _monitor.AdministrationUnusableSince("CONTOSO-CA2"));
        Assert.Null(_monitor.AdministrationUnusableSince("CONTOSO-CA"));
    }

    [Fact]
    public void A_Refusal_corrects_what_the_probe_found_and_is_reachable()
    {
        _monitor.Record(
            [
                CertificationAuthorityReachability.Reached("CONTOSO-CA", s_now, [], loaded: null),
                CertificationAuthorityReachability.Reached("FABRIKAM-CA", s_now, [], loaded: null),
            ],
            s_now);

        _monitor.MarkRefused("contoso-ca", s_now.AddSeconds(5), "Denied by the CA.");

        CertificationAuthorityReachability refused = Assert.Single(_monitor.Current, outcome => outcome.Answer is ReachabilityAnswer.Refused);
        Assert.Equal("contoso-ca", refused.Name);
        Assert.Equal("Denied by the CA.", refused.Failure);
        Assert.True(refused.IsReachable);
        Assert.False(_monitor.IsKnownUnreachable("CONTOSO-CA"));
        Assert.Equal(2, _monitor.Current.Count);
    }

    [Fact]
    public void Only_a_Certification_Authority_that_did_not_answer_is_known_unreachable()
    {
        _monitor.MarkUnreachable("CONTOSO-CA", s_now, "The RPC server is unavailable.");

        Assert.True(_monitor.IsKnownUnreachable("contoso-ca"));
        Assert.False(_monitor.IsKnownUnreachable("FABRIKAM-CA"));
        Assert.False(Assert.Single(_monitor.Current).IsReachable);
    }

    [Fact]
    public void A_Certification_Authority_that_Refused_is_marked_so_in_the_view_and_its_directory_copy_is_kept()
    {
        _monitor.MarkRefused("CONTOSO-CA", s_now, "Denied.");

        CertificationAuthority applied = Assert.Single(_monitor.Apply([Authority("CONTOSO-CA", "AcmeWebServer")]));

        Assert.True(applied.Refused);
        Assert.True(applied.EnrollPermitted);
        Assert.Empty(applied.TemplatesNotLoaded);
    }

    [Fact]
    public void A_Certification_Authority_that_answered_has_the_templates_it_had_not_loaded_named_by_their_OIDs()
    {
        string webServer = TestOids.For("AcmeWebServer");
        string client = TestOids.For("AcmeClient");
        _monitor.Record(
            [CertificationAuthorityReachability.Reached("CONTOSO-CA", s_now, [webServer, client], Loaded(client, TestOids.For("User")))],
            s_now);

        CertificationAuthority applied = Assert.Single(_monitor.Apply([Authority("CONTOSO-CA", "AcmeWebServer", "AcmeClient", "AcmeLater")]));

        Assert.False(applied.Refused);
        Assert.Equal([webServer], applied.TemplatesNotLoaded);
    }

    [Fact]
    public void A_listed_template_without_an_OID_is_not_taken_as_not_loaded()
    {
        // Such a template is not Servable for want of an OID (ADR 0063), and must be told so
        // rather than sent to wait for a Certification Authority that cannot name it.
        _monitor.Record([CertificationAuthorityReachability.Reached("CONTOSO-CA", s_now, [string.Empty], Loaded())], s_now);

        Assert.Empty(Assert.Single(_monitor.Apply([Authority("CONTOSO-CA", "AcmeWebServer")])).TemplatesNotLoaded);
    }

    [Fact]
    public void A_template_the_directory_listed_only_after_the_probe_is_not_taken_as_missing()
    {
        // The probe ran before the template was published; the directory listed it afterwards.
        // Until a probe has had the chance to see it, the directory's list stands (ADR 0061).
        var outcome =
            CertificationAuthorityReachability.Reached("CONTOSO-CA", s_now, ["AcmeWebServer"], Loaded("AcmeWebServer"));
        _monitor.Record([outcome], s_now);

        CertificationAuthority applied = Assert.Single(_monitor.Apply([Authority("CONTOSO-CA", "AcmeWebServer", "AcmeNew")]));

        Assert.Empty(applied.TemplatesNotLoaded);
    }

    [Fact]
    public void A_Certification_Authority_whose_list_could_not_be_read_takes_nothing_from_the_directory()
    {
        _monitor.Record([CertificationAuthorityReachability.Reached("CONTOSO-CA", s_now, ["AcmeWebServer"], loaded: null)], s_now);

        Assert.Empty(Assert.Single(_monitor.Apply([Authority("CONTOSO-CA", "AcmeWebServer")])).TemplatesNotLoaded);
    }

    [Fact]
    public void A_Certification_Authority_that_has_not_answered_is_left_as_the_directory_has_it()
    {
        CertificationAuthority unreachable = Authority("CONTOSO-CA", "AcmeWebServer");
        CertificationAuthority neverProbed = Authority("FABRIKAM-CA", "AcmeWebServer");
        _monitor.MarkUnreachable("CONTOSO-CA", s_now, "The RPC server is unavailable.");

        IReadOnlyList<CertificationAuthority> applied = _monitor.Apply([unreachable, neverProbed]);

        Assert.Same(unreachable, applied[0]);
        Assert.Same(neverProbed, applied[1]);
    }

    private static CertificationAuthorityReachability Reached(string name, DateTimeOffset at) =>
        CertificationAuthorityReachability.Reached(name, at, [], loaded: null);

    private static CertificationAuthorityReachability Unreachable(string name, DateTimeOffset at, string failure = "The RPC server is unavailable.") =>
        CertificationAuthorityReachability.Unreachable(name, at, failure);

    private static CertificationAuthorityReachability AdministrationWorks(string name, DateTimeOffset at) =>
        Reached(name, at) with { AdministrationProbed = true };

    private static CertificationAuthorityReachability AdministrationFails(string name, DateTimeOffset at, string failure = "Access is denied.") =>
        Reached(name, at) with { AdministrationFailure = failure, AdministrationProbed = true };

    private static CertificationAuthorityReachability AdministrationDenied(string name, DateTimeOffset at) =>
        AdministrationFails(name, at, "Grant 'Issue and Manage Certificates'.") with { AdministrationDenied = true };

    private AuditEvent Single(AuditEventDefinition definition) => Assert.Single(_audit.Written, written => written.Id == definition.Id);

    [Fact]
    public void The_first_probe_that_finds_a_Certification_Authority_unreachable_writes_5005_with_the_failure()
    {
        _monitor.Record([Unreachable("CONTOSO-CA", s_now)], s_now);

        AuditEvent written = Assert.Single(_audit.Written);
        Assert.Equal(AuditEvents.CertificationAuthorityUnreachable.Id, written.Id);
        Assert.Equal(AuditEventSeverity.Warning, written.Severity);
        Assert.Equal("CONTOSO-CA", written.Field(AuditFieldNames.CertificationAuthority));
        Assert.Equal("The RPC server is unavailable.", written.Field(AuditFieldNames.Reason));
    }

    [Fact]
    public void A_failure_with_no_text_is_written_as_an_empty_reason()
    {
        _monitor.Record([new CertificationAuthorityReachability("CONTOSO-CA", s_now, ReachabilityAnswer.Unreachable, Failure: null)], s_now);

        Assert.Equal(string.Empty, Single(AuditEvents.CertificationAuthorityUnreachable).Field(AuditFieldNames.Reason));
    }

    [Fact]
    public void The_first_probe_that_reaches_a_Certification_Authority_writes_nothing()
    {
        _monitor.Record([Reached("CONTOSO-CA", s_now)], s_now);
        _monitor.Record([Reached("CONTOSO-CA", s_now.AddMinutes(1))], s_now.AddMinutes(1));

        Assert.Empty(_audit.Written);
        Assert.Empty(_log.Entries);
    }

    [Fact]
    public void A_Certification_Authority_that_stays_unreachable_is_announced_once()
    {
        _monitor.Record([Unreachable("CONTOSO-CA", s_now)], s_now);
        _monitor.Record([Unreachable("CONTOSO-CA", s_now.AddMinutes(1), "Still down.")], s_now.AddMinutes(1));
        _monitor.MarkUnreachable("contoso-ca", s_now.AddMinutes(2), "Down for a submission too.");

        Assert.Single(_audit.Written);
    }

    [Fact]
    public void Reaching_a_Certification_Authority_again_writes_5006_naming_when_the_outage_began()
    {
        _monitor.Record([Unreachable("CONTOSO-CA", s_now)], s_now);
        _monitor.Record([Unreachable("CONTOSO-CA", s_now.AddMinutes(1))], s_now.AddMinutes(1));
        _monitor.Record([Reached("CONTOSO-CA", s_now.AddMinutes(2))], s_now.AddMinutes(2));

        AuditEvent reachable = Single(AuditEvents.CertificationAuthorityReachable);
        Assert.Equal(AuditEventSeverity.Informational, reachable.Severity);
        Assert.Equal("CONTOSO-CA", reachable.Field(AuditFieldNames.CertificationAuthority));
        Assert.Equal("2026-03-01T12:00:00Z", reachable.Field(AuditFieldNames.UnreachableSince));
        (LogLevel level, string message) = Assert.Single(_log.Entries);
        Assert.Equal(LogLevel.Information, level);
        Assert.Contains("can be reached again", message);
        Assert.Contains("CONTOSO-CA", message);

        _monitor.Record([Reached("CONTOSO-CA", s_now.AddMinutes(3))], s_now.AddMinutes(3));

        Assert.Equal(2, _audit.Written.Count);
    }

    [Fact]
    public void A_Certification_Authority_that_goes_from_unreachable_to_Refused_was_reached_and_writes_5006()
    {
        _monitor.Record([Unreachable("CONTOSO-CA", s_now)], s_now);
        _monitor.Record([CertificationAuthorityReachability.Refusal("CONTOSO-CA", s_now.AddMinutes(1), "Maintenance.")], s_now.AddMinutes(1));

        Assert.Equal([AuditEvents.CertificationAuthorityUnreachable.Id, AuditEvents.CertificationAuthorityReachable.Id], _audit.Written.Select(written => written.Id));
    }

    [Fact]
    public void A_submission_that_could_not_reach_a_Certification_Authority_writes_5005_and_a_later_refusal_5006()
    {
        _monitor.Record([Reached("CONTOSO-CA", s_now)], s_now);

        _monitor.MarkUnreachable("CONTOSO-CA", s_now.AddSeconds(30), "The RPC server is unavailable.");
        _monitor.MarkRefused("CONTOSO-CA", s_now.AddSeconds(40), "Denied.");

        Assert.Equal([AuditEvents.CertificationAuthorityUnreachable.Id, AuditEvents.CertificationAuthorityReachable.Id], _audit.Written.Select(written => written.Id));
        Assert.Equal("2026-03-01T12:00:30Z", Single(AuditEvents.CertificationAuthorityReachable).Field(AuditFieldNames.UnreachableSince));
    }

    [Fact]
    public void Each_Certification_Authority_is_followed_on_its_own()
    {
        _monitor.Record([Unreachable("CONTOSO-CA", s_now), Reached("FABRIKAM-CA", s_now)], s_now);
        _monitor.Record([Reached("CONTOSO-CA", s_now.AddMinutes(1)), Unreachable("FABRIKAM-CA", s_now.AddMinutes(1))], s_now.AddMinutes(1));

        Assert.Equal(
            [("CONTOSO-CA", 5005), ("CONTOSO-CA", 5006), ("FABRIKAM-CA", 5005)],
            _audit.Written.Select(written => (written.Field(AuditFieldNames.CertificationAuthority)!, written.Id)));
    }

    [Fact]
    public void A_failing_administration_interface_writes_5007_once_and_its_recovery_5008()
    {
        _monitor.Record([AdministrationWorks("CONTOSO-CA", s_now)], s_now);
        Assert.Empty(_audit.Written);

        _monitor.Record([AdministrationFails("CONTOSO-CA", s_now.AddMinutes(1))], s_now.AddMinutes(1));
        _monitor.Record([AdministrationFails("CONTOSO-CA", s_now.AddMinutes(2), "Still denied.")], s_now.AddMinutes(2));
        _monitor.Record([AdministrationWorks("CONTOSO-CA", s_now.AddMinutes(3))], s_now.AddMinutes(3));
        _monitor.Record([AdministrationWorks("CONTOSO-CA", s_now.AddMinutes(4))], s_now.AddMinutes(4));

        AuditEvent unusable = Single(AuditEvents.CertificationAuthorityAdministrationUnusable);
        Assert.Equal(AuditEventSeverity.Warning, unusable.Severity);
        Assert.Equal("Access is denied.", unusable.Field(AuditFieldNames.Reason));
        AuditEvent usable = Single(AuditEvents.CertificationAuthorityAdministrationUsable);
        Assert.Equal(AuditEventSeverity.Informational, usable.Severity);
        Assert.Equal("2026-03-01T12:01:00Z", usable.Field(AuditFieldNames.UnusableSince));
        Assert.Equal(2, _audit.Written.Count);
        Assert.Contains("administration interface", Assert.Single(_log.Entries).Message);
    }

    [Fact]
    public void A_denied_administration_interface_writes_5009_once_and_its_recovery_5008()
    {
        _monitor.Record([AdministrationDenied("CONTOSO-CA", s_now)], s_now);
        _monitor.Record([AdministrationDenied("CONTOSO-CA", s_now.AddMinutes(1))], s_now.AddMinutes(1));
        _monitor.Record([AdministrationWorks("CONTOSO-CA", s_now.AddMinutes(2))], s_now.AddMinutes(2));

        Assert.Equal(
            [AuditEvents.CertificationAuthorityAdministrationDenied.Id, AuditEvents.CertificationAuthorityAdministrationUsable.Id],
            _audit.Written.Select(written => written.Id));
        AuditEvent denied = Single(AuditEvents.CertificationAuthorityAdministrationDenied);
        Assert.Equal(AuditEventSeverity.Warning, denied.Severity);
        Assert.Equal("Grant 'Issue and Manage Certificates'.", denied.Field(AuditFieldNames.Reason));
        Assert.Equal("2026-03-01T12:00:00Z", Single(AuditEvents.CertificationAuthorityAdministrationUsable).Field(AuditFieldNames.UnusableSince));
    }

    [Fact]
    public void A_change_between_a_denial_and_a_blocked_path_is_announced_and_keeps_when_it_began()
    {
        _monitor.Record([AdministrationFails("CONTOSO-CA", s_now)], s_now);
        _monitor.Record([AdministrationDenied("CONTOSO-CA", s_now.AddMinutes(1))], s_now.AddMinutes(1));
        _monitor.Record([AdministrationFails("CONTOSO-CA", s_now.AddMinutes(2))], s_now.AddMinutes(2));
        _monitor.Record([AdministrationWorks("CONTOSO-CA", s_now.AddMinutes(3))], s_now.AddMinutes(3));

        Assert.Equal(
            [
                AuditEvents.CertificationAuthorityAdministrationUnusable.Id,
                AuditEvents.CertificationAuthorityAdministrationDenied.Id,
                AuditEvents.CertificationAuthorityAdministrationUnusable.Id,
                AuditEvents.CertificationAuthorityAdministrationUsable.Id,
            ],
            _audit.Written.Select(written => written.Id));
        Assert.Equal("2026-03-01T12:00:00Z", Single(AuditEvents.CertificationAuthorityAdministrationUsable).Field(AuditFieldNames.UnusableSince));
    }

    [Fact]
    public void Switching_revocation_off_while_the_administration_interface_fails_writes_no_5008_and_failing_again_writes_a_new_5007()
    {
        _monitor.Record([AdministrationFails("CONTOSO-CA", s_now)], s_now);

        // Revocation off: the probe did not run, so the outcome carries neither a failure nor a success.
        _monitor.Record([Reached("CONTOSO-CA", s_now.AddMinutes(1))], s_now.AddMinutes(1));
        _monitor.Record([AdministrationFails("CONTOSO-CA", s_now.AddMinutes(2))], s_now.AddMinutes(2));

        Assert.Equal(
            [AuditEvents.CertificationAuthorityAdministrationUnusable.Id, AuditEvents.CertificationAuthorityAdministrationUnusable.Id],
            _audit.Written.Select(written => written.Id));
    }

    [Fact]
    public void A_Certification_Authority_that_became_unreachable_has_no_administration_interface_to_judge()
    {
        _monitor.Record([AdministrationFails("CONTOSO-CA", s_now)], s_now);
        _monitor.Record([Unreachable("CONTOSO-CA", s_now.AddMinutes(1))], s_now.AddMinutes(1));
        _monitor.Record([AdministrationWorks("CONTOSO-CA", s_now.AddMinutes(2))], s_now.AddMinutes(2));

        Assert.Equal(
            [
                AuditEvents.CertificationAuthorityAdministrationUnusable.Id,
                AuditEvents.CertificationAuthorityUnreachable.Id,
                AuditEvents.CertificationAuthorityReachable.Id,
            ],
            _audit.Written.Select(written => written.Id));
    }

    [Fact]
    public void A_Certification_Authority_that_leaves_discovery_while_its_administration_interface_fails_is_forgotten_without_an_event()
    {
        _monitor.Record([AdministrationFails("FABRIKAM-CA", s_now)], s_now);
        _monitor.Record([Reached("CONTOSO-CA", s_now.AddMinutes(1))], s_now.AddMinutes(1));

        // It returns with a working interface: it starts again as never probed, so nothing says it recovered.
        _monitor.Record([AdministrationWorks("FABRIKAM-CA", s_now.AddMinutes(2))], s_now.AddMinutes(2));

        Assert.Equal([AuditEvents.CertificationAuthorityAdministrationUnusable.Id], _audit.Written.Select(written => written.Id));
    }

    [Fact]
    public void A_Certification_Authority_that_leaves_discovery_while_unreachable_is_forgotten_without_an_event()
    {
        _monitor.Record([Unreachable("CONTOSO-CA", s_now), AdministrationFails("FABRIKAM-CA", s_now)], s_now);
        _monitor.Record([Reached("FABRIKAM-CA", s_now.AddMinutes(1))], s_now.AddMinutes(1));

        // It returns: it starts again as never probed, so being reached says nothing, and failing again says so again.
        _monitor.Record([Reached("CONTOSO-CA", s_now.AddMinutes(2)), Reached("FABRIKAM-CA", s_now.AddMinutes(2))], s_now.AddMinutes(2));
        _monitor.Record([Unreachable("CONTOSO-CA", s_now.AddMinutes(3))], s_now.AddMinutes(3));

        Assert.Equal(
            [
                AuditEvents.CertificationAuthorityUnreachable.Id,
                AuditEvents.CertificationAuthorityAdministrationUnusable.Id,
                AuditEvents.CertificationAuthorityUnreachable.Id,
            ],
            _audit.Written.Select(written => written.Id));
        Assert.Empty(_log.Entries);
    }

    [Fact]
    public void The_events_carry_the_correlation_of_what_was_running()
    {
        _monitor.Record([Unreachable("CONTOSO-CA", s_now)], s_now);

        Assert.Equal(CorrelationContext.None, Single(AuditEvents.CertificationAuthorityUnreachable).Field(AuditFieldNames.CorrelationId));
    }
}
