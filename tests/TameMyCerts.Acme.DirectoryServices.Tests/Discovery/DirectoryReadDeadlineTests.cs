using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.DirectoryServices.Tests.Fakes;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// A domain controller that accepts the LDAP connection and never answers the bind is bounded by
/// nothing the LDAP library offers. The read of Active Directory therefore has a deadline: a read
/// that misses it is an outage like any other, the view in place is kept, the read is left to
/// finish on its own, and no second read is made until it has.
/// </summary>
public sealed class DirectoryReadDeadlineTests
{
    private const string CaName = "CONTOSO-ISSUING-CA";
    private const string TemplateName = "AcmeWebServer";

    private static readonly DateTimeOffset s_start = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);

    private readonly FakeActiveDirectoryReader _directory = new();
    private readonly FakeTimeProvider _clock = new(s_start);
    private readonly RecordingLogger<DiscoveredCertificationAuthorityCatalog> _log = new();
    private readonly DiscoveredCertificationAuthorityCatalog _catalog;

    public DirectoryReadDeadlineTests()
    {
        _catalog = new DiscoveredCertificationAuthorityCatalog(
            _directory,
            new FakeEnrollmentIdentityToken(),
            new FakeRequestAgentCertificateStore(),
            new FakeKeyAlgorithmSupport(),
            new CertificationAuthorityReachabilityMonitor(new FakeAuditSink(), new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System),
            _clock,
            new FakeAuditSink(),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            _log);

        _directory.EnrollmentIdentityUnresolved = "Not asked.";
    }

    private static string Expired(DateTimeOffset since) =>
        string.Create(CultureInfo.InvariantCulture, $"Active Directory did not answer within 60 seconds; the read has been waiting since {since:u}.");

    private void Publish(params string[] templates)
    {
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry(CaName, templates, Sddl.GrantingEnrollToAuthenticatedUsers()));

        foreach (string template in templates)
        {
            _directory.CertificateTemplates.Add(new CertificateTemplateEntry(
                template,
                TestOids.For(template),
                template,
                Flags: 0,
                CertificateNameFlags: 0x1,
                EnrollmentFlags: 0,
                Revision: 100,
                OverlapPeriod: null,
                Sddl.GrantingEnrollTo(FakeEnrollmentIdentityToken.Sid),
                SchemaVersion: 4,
                RequestAgentSignatureCount: 0,
                PrivateKeyFlags: 0,
                RequestAgentApplicationPolicies: ["msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-Hash-Algorithm`PZPWSTR`SHA1`"],
                RequestAgentIssuancePolicies: [],
                ExtendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
                MinimumKeySize: 2048,
                SupersededTemplates: []));
        }
    }

    private Task RefreshAsync() => _catalog.RefreshAsync(TestContext.Current.CancellationToken);

    /// <summary>Makes every read hang until <paramref name="release"/> completes, and signals when one has started.</summary>
    private TaskCompletionSource Hang(Task release)
    {
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        _directory.WhileReading = () =>
        {
            started.TrySetResult();

            return release;
        };

        return started;
    }

    /// <summary>The Error lines about the outage, each with the text of the exception written with it.</summary>
    private List<(string Message, string? Reason)> Outages()
    {
        lock (_log.Entries)
        {
            return
            [
                .. _log.Entries
                    .Select((entry, index) => (entry.Level, entry.Message, Reason: _log.Exceptions[index]?.Message))
                    .Where(entry => entry.Level == LogLevel.Error && entry.Message.StartsWith("Active Directory could not be read", StringComparison.Ordinal))
                    .Select(entry => (entry.Message, entry.Reason)),
            ];
        }
    }

    private List<string> ReturnedLate()
    {
        lock (_log.Entries)
        {
            return [.. _log.Entries.Where(entry => entry.Message.Contains("returned after", StringComparison.Ordinal)).Select(entry => $"{entry.Level}: {entry.Message}")];
        }
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(s_patience);

        while (!condition())
        {
            await Task.Delay(10, timeout.Token);
        }
    }

    [Fact]
    public async Task A_read_that_has_not_answered_at_its_deadline_keeps_the_view_in_place_and_logs_the_outage_with_the_deadline()
    {
        Publish(TemplateName);
        await RefreshAsync();
        IReadOnlyList<CertificationAuthority> view = _catalog.CertificationAuthorities;
        _clock.Advance(TimeSpan.FromMinutes(5));
        DateTimeOffset startedAt = _clock.GetUtcNow();
        TaskCompletionSource never = new();
        Hang(never.Task);

        Task refresh = RefreshAsync();
        _clock.Advance(DiscoveredCertificationAuthorityCatalog.ReadDeadline);
        await refresh.WaitAsync(s_patience, TestContext.Current.CancellationToken);

        Assert.Same(view, _catalog.CertificationAuthorities);
        Assert.Equal(s_start, _catalog.LastRefreshedAt);
        Assert.Equal(startedAt, _catalog.LastAttemptedAt);
        Assert.Equal(
            [($"Active Directory could not be read. Serving the last known good view, read at {s_start.ToString(CultureInfo.InvariantCulture)} (00:05:00 ago).", Expired(startedAt))],
            Outages());
    }

    [Fact]
    public async Task A_first_read_that_misses_its_deadline_leaves_the_catalog_empty_and_says_no_view_has_been_read()
    {
        Publish(TemplateName);
        TaskCompletionSource never = new();
        Hang(never.Task);

        Task refresh = RefreshAsync();
        _clock.Advance(DiscoveredCertificationAuthorityCatalog.ReadDeadline);
        await refresh.WaitAsync(s_patience, TestContext.Current.CancellationToken);

        Assert.Empty(_catalog.CertificationAuthorities);
        Assert.Null(_catalog.LastRefreshedAt);
        Assert.Equal(s_start, _catalog.LastAttemptedAt);
        Assert.Equal(
            [("Active Directory could not be read and no view has been read yet. No Certificate Template can be served until it is.", Expired(s_start))],
            Outages());
    }

    [Fact]
    public async Task A_refresh_while_the_abandoned_read_is_outstanding_makes_no_second_read_and_names_when_the_first_started()
    {
        Publish(TemplateName);
        TaskCompletionSource never = new();
        Hang(never.Task);
        Task first = RefreshAsync();
        _clock.Advance(DiscoveredCertificationAuthorityCatalog.ReadDeadline);
        await first.WaitAsync(s_patience, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(5));

        Task second = RefreshAsync();

        Assert.True(second.IsCompletedSuccessfully);
        Assert.Equal(1, _directory.Reads);
        Assert.Equal(_clock.GetUtcNow(), _catalog.LastAttemptedAt);
        Assert.Equal([Expired(s_start), Expired(s_start)], Outages().Select(outage => outage.Reason));
    }

    [Fact]
    public async Task An_abandoned_read_that_returns_is_logged_with_how_late_it_was_its_result_discarded_and_the_next_refresh_reads_afresh()
    {
        Publish(TemplateName);
        await RefreshAsync();
        IReadOnlyList<CertificationAuthority> view = _catalog.CertificationAuthorities;
        _clock.Advance(TimeSpan.FromMinutes(5));
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Hang(release.Task);
        Task hung = RefreshAsync();
        _clock.Advance(DiscoveredCertificationAuthorityCatalog.ReadDeadline);
        await hung.WaitAsync(s_patience, TestContext.Current.CancellationToken);

        // The directory changes meanwhile; what the late read found must not become the view.
        _directory.EnrollmentServices.Clear();
        _clock.Advance(TimeSpan.FromSeconds(75));
        release.SetResult();
        await WaitForAsync(() => ReturnedLate().Count > 0);
        IReadOnlyList<CertificationAuthority> afterTheLateReturn = _catalog.CertificationAuthorities;
        _directory.WhileReading = null;
        _clock.Advance(TimeSpan.FromMinutes(5));
        await RefreshAsync();

        Assert.Same(view, afterTheLateReturn);
        Assert.Equal(
            ["Information: The read of Active Directory returned after 00:02:15, 00:01:15 past its deadline. Its result is discarded; the next refresh reads afresh."],
            ReturnedLate());
        Assert.Equal(3, _directory.Reads);
        Assert.Empty(_catalog.CertificationAuthorities);
        Assert.Equal(_clock.GetUtcNow(), _catalog.LastRefreshedAt);
    }

    [Fact]
    public async Task A_read_that_answers_a_tick_before_its_deadline_replaces_the_view()
    {
        // The deadline is the first moment the read counts as not answered: the timeout fires
        // when the clock reaches it, as the previous test's exact advance shows.
        Publish(TemplateName);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource started = Hang(release.Task);

        Task refresh = RefreshAsync();
        await started.Task.WaitAsync(s_patience, TestContext.Current.CancellationToken);
        _clock.Advance(DiscoveredCertificationAuthorityCatalog.ReadDeadline - TimeSpan.FromTicks(1));
        release.SetResult();
        await refresh.WaitAsync(s_patience, TestContext.Current.CancellationToken);

        Assert.Single(_catalog.CertificationAuthorities);
        Assert.Equal(s_start, _catalog.LastRefreshedAt);
        Assert.Empty(Outages());
        Assert.Empty(ReturnedLate());
    }

    [Fact]
    public async Task Stopping_while_a_read_waits_for_its_deadline_propagates_and_records_nothing()
    {
        Publish(TemplateName);
        using var stopping = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        TaskCompletionSource never = new();
        TaskCompletionSource started = Hang(never.Task);

        Task refresh = _catalog.RefreshAsync(stopping.Token);
        await started.Task.WaitAsync(s_patience, TestContext.Current.CancellationToken);
        await stopping.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => refresh.WaitAsync(s_patience, TestContext.Current.CancellationToken));
        Assert.Empty(Outages());
        Assert.Null(_catalog.LastRefreshedAt);

        // Not held as outstanding: the next refresh reads.
        _directory.WhileReading = null;
        await RefreshAsync();
        Assert.Equal(2, _directory.Reads);
        Assert.Single(_catalog.CertificationAuthorities);
    }

    [Fact]
    public async Task A_read_that_fails_with_a_timeout_of_its_own_is_reported_in_its_own_words_and_is_not_held_as_outstanding()
    {
        Publish(TemplateName);
        _directory.Failure = new TimeoutException("The LDAP server did not answer in time.");
        await RefreshAsync();

        _directory.Failure = null;
        _clock.Advance(TimeSpan.FromMinutes(5));
        await RefreshAsync();

        Assert.Equal(["The LDAP server did not answer in time."], Outages().Select(outage => outage.Reason));
        Assert.Equal(2, _directory.Reads);
        Assert.Single(_catalog.CertificationAuthorities);
        Assert.Empty(ReturnedLate());
    }
}
