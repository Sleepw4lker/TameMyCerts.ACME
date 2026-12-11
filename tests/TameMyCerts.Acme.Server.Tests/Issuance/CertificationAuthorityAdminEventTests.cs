using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Tests.Fakes;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Tests.Fakes;

namespace TameMyCerts.Acme.Server.Tests.Issuance;

/// <summary>
/// The Certification Authorities' Admin Events (ADR 0009): a call hung past five minutes (6060), denials
/// across three Accounts in an hour or with a disposition no client can cause (6062), and answers a
/// Servable template should never produce, written at the first and counted after (6064 to 6068).
/// </summary>
public sealed class CertificationAuthorityAdminEventTests
{
    private const string Contoso = @"ca.example.test\CONTOSO-ISSUING-CA";
    private const string Fabrikam = @"ca.example.test\FABRIKAM-ISSUING-CA";
    private const string Template = "AcmeWebServer";
    private const int PolicyDenial = unchecked((int)0x80094801);

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero));
    private readonly FakeAdminEventSink _sink = new();
    private readonly CorrelationContext _correlation = new(NullLogger<CorrelationContext>.Instance);
    private readonly AdminEventFloodControl _floodControl;
    private readonly CertificationAuthorityCallLimit _callLimit;
    private readonly CertificationAuthorityHangMonitor _hangs;
    private readonly AdminConditionTrackers _denialConditions;
    private readonly CertificationAuthorityDenialMonitor _denials;
    private readonly AdminConditionTrackers _answerConditions;
    private readonly CertificationAuthorityAnswerMonitor _answers;

    public CertificationAuthorityAdminEventTests()
    {
        _floodControl = new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance);
        _callLimit = new CertificationAuthorityCallLimit(_clock);
        _hangs = new CertificationAuthorityHangMonitor(_callLimit, new AdminConditionTrackers(_floodControl, _clock), _correlation, _clock);
        _denialConditions = new AdminConditionTrackers(_floodControl, _clock);
        _denials = new CertificationAuthorityDenialMonitor(_denialConditions, _correlation);
        _answerConditions = new AdminConditionTrackers(_floodControl, _clock);
        _answers = new CertificationAuthorityAnswerMonitor(_answerConditions, _correlation);
    }

    // B5: a hung Certification Authority.

    [Fact]
    public async Task A_call_in_flight_for_more_than_five_minutes_raises_6060_and_its_end_clears_it_with_6061()
    {
        DateTimeOffset started = _clock.GetUtcNow();
        IDisposable hung = await _callLimit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        _clock.Advance(CertificationAuthorityHangMonitor.HungAfter);
        IDisposable recent = await _callLimit.EnterAsync(Contoso, TestContext.Current.CancellationToken);

        _hangs.Measure();
        Assert.Empty(_sink.Written);

        _clock.Advance(TimeSpan.FromSeconds(1));
        _hangs.Measure();
        _hangs.Measure();

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(AdminEvents.CertificationAuthorityCallHung.Id, raised.Id);
        Assert.Equal($"CertificationAuthorityCallHung/{Contoso}", raised.Condition);
        Assert.Equal(Contoso, raised.Field(AdminFieldNames.CertificationAuthority));
        Assert.Equal("1", raised.Field(AdminFieldNames.HungCalls));
        Assert.Equal("2", raised.Field(AdminFieldNames.CallsInFlight));
        Assert.Equal(AuditEvents.Timestamp(started.UtcDateTime), raised.Field(AdminFieldNames.Since));

        hung.Dispose();
        _hangs.Measure();

        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(AdminEvents.CertificationAuthorityCallsAnswered.Id, cleared.Id);
        Assert.Equal(raised.Condition, cleared.Condition);
        Assert.Equal("1", cleared.Field(AdminFieldNames.CallsInFlight));
        Assert.Equal(AuditEvents.Timestamp(started.UtcDateTime), cleared.Field(AdminFieldNames.Since));
        recent.Dispose();
    }

    [Fact]
    public async Task A_burst_of_calls_that_each_answer_in_time_raises_nothing()
    {
        List<IDisposable> places = [];

        for (int index = 0; index < CertificationAuthorityCallLimit.MaximumConcurrentCalls; index++)
        {
            places.Add(await _callLimit.EnterAsync(Contoso, TestContext.Current.CancellationToken));
        }

        _clock.Advance(TimeSpan.FromMinutes(4));
        _hangs.Measure();
        places.ForEach(place => place.Dispose());
        _hangs.Measure();

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public async Task A_hung_condition_keeps_its_beginning_while_a_later_call_hangs_on_after_the_first_ended()
    {
        DateTimeOffset started = _clock.GetUtcNow();
        IDisposable first = await _callLimit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(1));
        IDisposable second = await _callLimit.EnterAsync(Contoso.ToUpperInvariant(), TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(5));
        _hangs.Measure();
        first.Dispose();
        _clock.Advance(AdminEventFloodControl.RepeatInterval);

        _hangs.Measure();

        Assert.Equal(2, _sink.Written.Count);
        Assert.All(_sink.Written, written =>
        {
            Assert.Equal(AdminEvents.CertificationAuthorityCallHung.Id, written.Id);
            Assert.Equal(AuditEvents.Timestamp(started.UtcDateTime), written.Field(AdminFieldNames.Since));
        });
        second.Dispose();
    }

    [Fact]
    public async Task A_condition_found_with_several_calls_hung_at_once_begins_with_the_oldest_of_them()
    {
        DateTimeOffset started = _clock.GetUtcNow();
        IDisposable first = await _callLimit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(1));
        IDisposable second = await _callLimit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        _clock.Advance(CertificationAuthorityHangMonitor.HungAfter + TimeSpan.FromSeconds(1));

        _hangs.Measure();

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal("2", raised.Field(AdminFieldNames.HungCalls));
        Assert.Equal(AuditEvents.Timestamp(started.UtcDateTime), raised.Field(AdminFieldNames.Since));
        second.Dispose();
        first.Dispose();
    }

    [Fact]
    public async Task A_Certification_Authority_raised_in_one_spelling_and_hung_on_in_another_is_one_condition_and_is_cleared()
    {
        string otherSpelling = Contoso.ToUpperInvariant();
        IDisposable first = await _callLimit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(1));
        IDisposable second = await _callLimit.EnterAsync(otherSpelling, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(5));
        _hangs.Measure();
        first.Dispose();
        _clock.Advance(TimeSpan.FromMinutes(1));

        // Only the call in the other spelling is left, and it is still hung: the same condition.
        _hangs.Measure();
        second.Dispose();
        _hangs.Measure();

        Assert.Equal(
            [AdminEvents.CertificationAuthorityCallHung.Id, AdminEvents.CertificationAuthorityCallsAnswered.Id],
            _sink.Written.Select(written => written.Id));
        Assert.All(_sink.Written, written =>
        {
            Assert.Equal($"CertificationAuthorityCallHung/{Contoso}", written.Condition);
            Assert.Equal(Contoso, written.Field(AdminFieldNames.CertificationAuthority));
        });
        Assert.False(_floodControl.IsActive($"CertificationAuthorityCallHung/{otherSpelling}"));
        Assert.False(_floodControl.IsActive($"CertificationAuthorityCallHung/{Contoso}"));
    }

    [Fact]
    public async Task A_condition_hung_on_in_another_spelling_is_repeated_a_day_later_in_the_spelling_it_was_raised_with()
    {
        string otherSpelling = Contoso.ToUpperInvariant();
        IDisposable first = await _callLimit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(1));
        using IDisposable second = await _callLimit.EnterAsync(otherSpelling, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(5));
        _hangs.Measure();
        first.Dispose();

        // A day on, only the call in the other spelling is left, and the condition is due to be
        // written again: the repeat names the Certification Authority as the condition was raised.
        _clock.Advance(AdminEventFloodControl.RepeatInterval);
        _hangs.Measure();

        Assert.Equal(
            [(AdminEvents.CertificationAuthorityCallHung.Id, Contoso), (AdminEvents.CertificationAuthorityCallHung.Id, Contoso)],
            _sink.Written.Select(written => (written.Id, written.Field(AdminFieldNames.CertificationAuthority))));
    }

    [Fact]
    public async Task A_call_that_hangs_on_after_the_clock_is_set_back_raises_6060_five_minutes_after_it_started_all_the_same()
    {
        // How long a call has been in flight is measured on the monotonic clock, so a clock set back
        // a day does not hide a hung call for a day.
        SettableClock clock = new(_clock.GetUtcNow());
        AdminEventFloodControl floodControl = new(_sink, clock, NullLogger<AdminEventFloodControl>.Instance);
        CertificationAuthorityCallLimit callLimit = new(clock);
        CertificationAuthorityHangMonitor hangs = new(callLimit, new AdminConditionTrackers(floodControl, clock), _correlation, clock);
        DateTimeOffset started = clock.Now;
        using IDisposable hung = await callLimit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        clock.Now -= TimeSpan.FromDays(1);

        clock.Now += CertificationAuthorityHangMonitor.HungAfter;
        hangs.Measure();
        Assert.Empty(_sink.Written);

        clock.Now += TimeSpan.FromSeconds(1);
        hangs.Measure();

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(AdminEvents.CertificationAuthorityCallHung.Id, raised.Id);
        Assert.Equal("1", raised.Field(AdminFieldNames.HungCalls));
        Assert.Equal(AuditEvents.Timestamp(started.UtcDateTime), raised.Field(AdminFieldNames.Since));
    }

    // B6: a Certification Authority denying many requests.

    [Fact]
    public void Denials_of_three_Accounts_within_an_hour_raise_6062_and_two_do_not()
    {
        _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, PolicyDenial, "Denied by Policy Module", "account-1", "order-1");
        _clock.Advance(TimeSpan.FromMinutes(10));
        _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, PolicyDenial, "Denied by Policy Module", "account-2", "order-2");
        _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, PolicyDenial, "Denied by Policy Module", "account-2", "order-3");
        _denials.RecordDenial("CONTOSO-ISSUING-CA", "AcmeOtherTemplate", PolicyDenial, "Denied by Policy Module", "account-3", "order-4");
        _denials.RecordDenial("FABRIKAM-ISSUING-CA", Template, PolicyDenial, "Denied by Policy Module", "account-3", "order-5");
        _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, unchecked((int)0x80094802), "Conflicting templates", "account-3", "order-6");

        Assert.Empty(_sink.Written);

        _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, PolicyDenial, "Denied by Policy Module, again", "account-3", "order-7");

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(AdminEvents.CertificationAuthorityDenyingRequests.Id, raised.Id);
        Assert.Equal("CertificationAuthorityDenyingRequests/CONTOSO-ISSUING-CA/AcmeWebServer/0x80094801", raised.Condition);
        Assert.Equal("0x80094801", raised.Field(AdminFieldNames.HResult));
        Assert.Equal("Denied by Policy Module, again", raised.Field(AdminFieldNames.DispositionMessage));
        Assert.Equal("4", raised.Field(AdminFieldNames.Denials));
        Assert.Equal("3", raised.Field(AdminFieldNames.Accounts));
        Assert.Equal("order-1 order-2 order-7", raised.Field(AdminFieldNames.SampleIds));
        Assert.Equal("2026-12-05T08:00:00Z", raised.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void Three_Accounts_spread_over_more_than_an_hour_raise_nothing()
    {
        _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, PolicyDenial, "Denied", "account-1", "order-1");
        _clock.Advance(TimeSpan.FromMinutes(30));
        _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, PolicyDenial, "Denied", "account-2", "order-2");
        _clock.Advance(TimeSpan.FromMinutes(30));
        _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, PolicyDenial, "Denied", "account-3", "order-3");

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void The_denials_clear_with_6063_once_the_last_hour_holds_too_few_Accounts()
    {
        for (int account = 1; account <= 3; account++)
        {
            _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, PolicyDenial, "Denied", $"account-{account}", $"order-{account}");
        }

        _clock.Advance(TimeSpan.FromMinutes(59));
        _denialConditions.Tick();
        Assert.Single(_sink.Written);

        _clock.Advance(TimeSpan.FromMinutes(1));
        _denialConditions.Tick();
        _denialConditions.Tick();

        Assert.Equal(2, _sink.Written.Count);
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(AdminEvents.CertificationAuthorityDenialsSubsided.Id, cleared.Id);
        Assert.Equal(_sink.Written[0].Condition, cleared.Condition);
        Assert.Equal("0x80094801", cleared.Field(AdminFieldNames.HResult));
        Assert.Equal("2026-12-05T08:00:00Z", cleared.Field(AdminFieldNames.Since));
    }

    [Theory]
    [InlineData(unchecked((int)0x80094800), "0x80094800")]
    [InlineData(unchecked((int)0x80094011), "0x80094011")]
    public void A_disposition_no_client_can_cause_raises_6062_at_its_first_occurrence_and_clears_an_hour_after_its_last(int hResult, string written)
    {
        _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, hResult, "The requested certificate template is not supported by this CA.", "account-1", "order-1");

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(written, raised.Field(AdminFieldNames.HResult));
        Assert.Equal("1", raised.Field(AdminFieldNames.Accounts));
        Assert.Contains(hResult, CertificationAuthorityDenialMonitor.NeverClientCaused);

        _clock.Advance(TimeSpan.FromMinutes(30));
        _denials.RecordDenial("CONTOSO-ISSUING-CA", Template, hResult, "Again", "account-1", "order-2");
        _clock.Advance(TimeSpan.FromMinutes(59));
        _denialConditions.Tick();
        Assert.Single(_sink.Written);

        _clock.Advance(TimeSpan.FromMinutes(1));
        _denialConditions.Tick();
        Assert.Equal(AdminEvents.CertificationAuthorityDenialsSubsided.Id, _sink.Written[^1].Id);
    }

    [Fact]
    public void The_list_of_dispositions_no_client_can_cause_is_exactly_the_documented_two()
    {
        Assert.Equal(
            [unchecked((int)0x80094011), unchecked((int)0x80094800)],
            CertificationAuthorityDenialMonitor.NeverClientCaused.Order());
    }

    // B7: answers a Servable template should never produce.

    [Fact]
    public void An_unexpected_answer_is_written_at_its_first_occurrence_and_counted_after()
    {
        using (_correlation.Begin("first-request"))
        {
            _answers.Record(AdminEvents.CertificationAuthorityHeldRequestPending, "CONTOSO-ISSUING-CA", Template, 4711, 0, "Taken Under Submission", "order-1");
        }

        _clock.Advance(TimeSpan.FromHours(1));

        for (int order = 2; order <= 5; order++)
        {
            _answers.Record(AdminEvents.CertificationAuthorityHeldRequestPending, "CONTOSO-ISSUING-CA", Template, 4710 + order, 0, "Taken Under Submission", $"order-{order}");
        }

        AdminEvent first = Assert.Single(_sink.Written);
        Assert.Equal(AdminEvents.CertificationAuthorityHeldRequestPending.Id, first.Id);
        Assert.Equal(AdminEventLevel.Error, first.Level);
        Assert.Equal("CertificationAuthorityHeldRequestPending/CONTOSO-ISSUING-CA/AcmeWebServer", first.Condition);
        Assert.Equal("4711", first.Field(AdminFieldNames.RequestId));
        Assert.Equal("0x00000000", first.Field(AdminFieldNames.HResult));
        Assert.Equal("Taken Under Submission", first.Field(AdminFieldNames.Detail));
        Assert.Equal("1", first.Field(AdminFieldNames.Occurrences));
        Assert.Equal("order-1", first.Field(AdminFieldNames.SampleIds));
        Assert.Equal("first-request", first.Field(AdminFieldNames.CorrelationId));
    }

    [Fact]
    public void An_answer_that_goes_on_is_written_again_with_its_count_after_a_day()
    {
        _answers.Record(AdminEvents.CertificationAuthorityFailedRequest, "CONTOSO-ISSUING-CA", Template, 4711, unchecked((int)0x80070057), "The parameter is incorrect.", "order-1");

        for (int hour = 1; hour <= 24; hour++)
        {
            _clock.Advance(TimeSpan.FromHours(1));
            _answers.Record(AdminEvents.CertificationAuthorityFailedRequest, "CONTOSO-ISSUING-CA", Template, 4711 + hour, unchecked((int)0x80070057), "The parameter is incorrect.", $"order-{hour + 1}");
            _answerConditions.Tick();
        }

        Assert.Equal(2, _sink.Written.Count);
        AdminEvent repeated = _sink.Written[^1];
        Assert.Equal("25", repeated.Field(AdminFieldNames.Occurrences));
        Assert.Equal("4735", repeated.Field(AdminFieldNames.RequestId));
        Assert.Equal("0x80070057", repeated.Field(AdminFieldNames.HResult));
        Assert.Equal("order-1 order-2 order-3", repeated.Field(AdminFieldNames.SampleIds));
        Assert.Equal("2026-12-05T08:00:00Z", repeated.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void Each_kind_template_and_Certification_Authority_is_a_condition_of_its_own()
    {
        _answers.Record(AdminEvents.CertificationAuthorityHeldRequestPending, "CONTOSO-ISSUING-CA", Template, 1, 0, "Pending", "order-1");
        _answers.Record(AdminEvents.CertificationAuthorityFailedRequest, "CONTOSO-ISSUING-CA", Template, 2, 0, "Failed", "order-2");
        _answers.Record(AdminEvents.CertificationAuthorityHeldRequestPending, "CONTOSO-ISSUING-CA", "AcmeOtherTemplate", 3, 0, "Pending", "order-3");
        _answers.Record(AdminEvents.CertificationAuthorityHeldRequestPending, "FABRIKAM-ISSUING-CA", Template, 4, 0, "Pending", "order-4");
        _answers.Record(AdminEvents.RequestAgentSignatureRefused, "CONTOSO-ISSUING-CA", Template, 5, unchecked((int)0x80094809), "Denied", "order-5");

        Assert.Equal(5, _sink.Written.Count);
        Assert.Equal(AdminEventLevel.Warning, _sink.Written[^1].Level);
    }

    [Fact]
    public void A_day_without_another_occurrence_clears_the_answer_with_6069_and_its_count()
    {
        _answers.Record(AdminEvents.CertificationAuthorityCertificateUnreadable, "CONTOSO-ISSUING-CA", Template, 4711, unchecked((int)0x80092009), "Cannot find the requested object.", "order-1");
        _clock.Advance(TimeSpan.FromHours(2));
        _answers.Record(AdminEvents.CertificationAuthorityCertificateUnreadable, "CONTOSO-ISSUING-CA", Template, 4712, unchecked((int)0x80092009), "Cannot find the requested object.", "order-2");
        _clock.Advance(CertificationAuthorityAnswerMonitor.QuietAfter - TimeSpan.FromSeconds(1));
        _answerConditions.Tick();

        // Still within a day of the last occurrence, and a day after the first was written: the
        // condition is written again, with its count, and not cleared.
        Assert.Equal(2, _sink.Written.Count);
        Assert.Equal(AdminEvents.CertificationAuthorityCertificateUnreadable.Id, _sink.Written[^1].Id);
        Assert.Equal("2", _sink.Written[^1].Field(AdminFieldNames.Occurrences));

        _clock.Advance(TimeSpan.FromSeconds(1));
        _answerConditions.Tick();
        _answerConditions.Tick();

        Assert.Equal(3, _sink.Written.Count);
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(AdminEvents.CertificationAuthorityAnswerCleared.Id, cleared.Id);
        Assert.Equal(_sink.Written[0].Condition, cleared.Condition);
        Assert.Equal("6066", cleared.Field(AdminFieldNames.ClearedEventId));
        Assert.Equal("2", cleared.Field(AdminFieldNames.Occurrences));
        Assert.Equal("2026-12-05T08:00:00Z", cleared.Field(AdminFieldNames.Since));

        // Once cleared, the next occurrence is news again.
        _answers.Record(AdminEvents.CertificationAuthorityCertificateUnreadable, "CONTOSO-ISSUING-CA", Template, 4713, 0, "Again", "order-3");
        Assert.Equal("1", _sink.Written[^1].Field(AdminFieldNames.Occurrences));
    }

    [Fact]
    public void An_issuance_from_the_same_Certification_Authority_and_template_clears_6064_and_6068_at_once_with_6069()
    {
        _answers.Record(AdminEvents.CertificationAuthorityHeldRequestPending, "CONTOSO-ISSUING-CA", Template, 1, 0, "Pending", "order-1");
        _answers.Record(AdminEvents.CertificationAuthorityHeldRequestPending, "CONTOSO-ISSUING-CA", Template, 2, 0, "Pending", "order-2");
        _answers.Record(AdminEvents.RequestAgentSignatureRefused, "CONTOSO-ISSUING-CA", Template, 3, unchecked((int)0x80094809), "Denied", "order-3");
        _clock.Advance(TimeSpan.FromMinutes(5));
        int raised = _sink.Written.Count;

        using (_correlation.Begin("issuing-request"))
        {
            _answers.Issued("CONTOSO-ISSUING-CA", Template);
        }

        AdminEvent[] cleared = [.. _sink.Written.Skip(raised)];
        Assert.Equal(2, cleared.Length);
        Assert.All(cleared, written =>
        {
            Assert.Equal(AdminEvents.CertificationAuthorityAnswerCleared.Id, written.Id);
            Assert.Equal("issuing-request", written.Field(AdminFieldNames.CorrelationId));
            Assert.Equal("2026-12-05T08:00:00Z", written.Field(AdminFieldNames.Since));
        });
        AdminEvent pending = Assert.Single(cleared, written => written.Field(AdminFieldNames.ClearedEventId) == "6064");
        Assert.Equal("CertificationAuthorityHeldRequestPending/CONTOSO-ISSUING-CA/AcmeWebServer", pending.Condition);
        Assert.Equal("2", pending.Field(AdminFieldNames.Occurrences));
        AdminEvent refused = Assert.Single(cleared, written => written.Field(AdminFieldNames.ClearedEventId) == "6068");
        Assert.Equal("RequestAgentSignatureRefused/CONTOSO-ISSUING-CA/AcmeWebServer", refused.Condition);
        Assert.Equal("1", refused.Field(AdminFieldNames.Occurrences));

        // Cleared at once, not again by the measurement a day later; the next occurrence is news again.
        _clock.Advance(CertificationAuthorityAnswerMonitor.QuietAfter);
        _answerConditions.Tick();
        Assert.Equal(raised + 2, _sink.Written.Count);
        _answers.Record(AdminEvents.CertificationAuthorityHeldRequestPending, "CONTOSO-ISSUING-CA", Template, 4, 0, "Pending", "order-4");
        Assert.Equal("1", _sink.Written[^1].Field(AdminFieldNames.Occurrences));
    }

    [Fact]
    public void An_issuance_leaves_6065_to_6067_and_other_templates_and_Certification_Authorities_to_their_quiet_day()
    {
        _answers.Record(AdminEvents.CertificationAuthorityFailedRequest, "CONTOSO-ISSUING-CA", Template, 1, unchecked((int)0x80070057), "Failed", "order-1");
        _answers.Record(AdminEvents.CertificationAuthorityCertificateUnreadable, "CONTOSO-ISSUING-CA", Template, 2, 0, "Unreadable", "order-2");
        _answers.Record(AdminEvents.CertificationAuthorityHeldCertificateDiffers, "CONTOSO-ISSUING-CA", Template, 3, 0, "Differs", "order-3");
        _answers.Record(AdminEvents.CertificationAuthorityHeldRequestPending, "CONTOSO-ISSUING-CA", "AcmeOtherTemplate", 4, 0, "Pending", "order-4");
        _answers.Record(AdminEvents.RequestAgentSignatureRefused, "FABRIKAM-ISSUING-CA", Template, 5, unchecked((int)0x80094809), "Denied", "order-5");
        int raised = _sink.Written.Count;

        _answers.Issued("CONTOSO-ISSUING-CA", Template);

        Assert.Equal(raised, _sink.Written.Count);

        _clock.Advance(CertificationAuthorityAnswerMonitor.QuietAfter);
        _answerConditions.Tick();

        Assert.Equal(
            ["6065", "6066", "6067", "6064", "6068"],
            _sink.Written.Skip(raised).Select(written => written.Field(AdminFieldNames.ClearedEventId)));
    }

    [Fact]
    public async Task The_work_unit_measures_hung_calls_and_the_condition_trackers_end_the_windows_every_background_cycle()
    {
        AdminConditionTrackers conditions = new(_floodControl, _clock);
        CertificationAuthorityDenialMonitor denials = new(conditions, _correlation);
        CertificationAuthorityAnswerMonitor answers = new(conditions, _correlation);
        CertificationAuthorityAdminEventWorkUnit unit = new(_hangs);
        AdminConditionTickWorkUnit tick = new(conditions);
        IDisposable hung = await _callLimit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        denials.RecordDenial("CONTOSO-ISSUING-CA", Template, CertificationAuthorityDenialMonitor.UnsupportedCertificateType, "Not supported", "account-1", "order-1");
        answers.Record(AdminEvents.CertificationAuthorityHeldCertificateDiffers, "CONTOSO-ISSUING-CA", Template, 4711, 0, "Another certificate", "order-1");
        _clock.Advance(AdminEventFloodControl.RepeatInterval);

        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(TestContext.Current.CancellationToken));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await tick.RunAsync(TestContext.Current.CancellationToken));

        Assert.Equal("Certification Authority Admin Events", unit.Name);
        Assert.Equal(
            [
                AdminEvents.CertificationAuthorityDenyingRequests.Id,
                AdminEvents.CertificationAuthorityHeldCertificateDiffers.Id,
                AdminEvents.CertificationAuthorityCallHung.Id,
                AdminEvents.CertificationAuthorityDenialsSubsided.Id,
                AdminEvents.CertificationAuthorityAnswerCleared.Id,
            ],
            _sink.Written.Select(written => written.Id));
        hung.Dispose();
    }
}
