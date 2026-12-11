using Microsoft.Extensions.Logging.Abstractions;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Tests.Fakes;

namespace TameMyCerts.Acme.Server.Tests.Issuance;

/// <summary>
/// The order in which the Certification Authorities publishing a template are tried (ADR 0061):
/// the ones not known to be unreachable first, in no particular order, and the rest after them
/// rather than not at all.
/// </summary>
public sealed class CertificationAuthorityChoiceTests
{
    private static readonly DateTimeOffset s_now = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    private readonly CertificationAuthorityReachabilityMonitor _reachability = new(new FakeAuditSink(), new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System);

    private CertificationAuthorityChoice Choice => new(_reachability);

    [Fact]
    public void Every_publisher_is_tried_when_nothing_is_known_about_any_of_them()
    {
        IReadOnlyList<string> order = Choice.Order(["A", "B", "C"]);

        Assert.Equal(["A", "B", "C"], order.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_Certification_Authority_the_last_probe_could_not_reach_is_tried_after_every_other()
    {
        _reachability.Record(
            [
                CertificationAuthorityReachability.Unreachable("A", s_now, "The RPC server is unavailable."),
                CertificationAuthorityReachability.Reached("B", s_now, [], loaded: null),
            ],
            s_now);

        IReadOnlyList<string> order = Choice.Order(["A", "B", "C"]);

        Assert.Equal("A", order[^1]);
        Assert.Equal(["B", "C"], order.Take(2).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_submission_failure_since_the_last_probe_counts_the_same_as_a_failed_probe()
    {
        _reachability.Record([CertificationAuthorityReachability.Reached("A", s_now, [], loaded: null)], s_now);
        _reachability.MarkUnreachable("a", s_now.AddSeconds(30), "The RPC server is unavailable.");

        IReadOnlyList<string> order = Choice.Order(["A", "B"]);

        Assert.Equal(["B", "A"], order);
        Assert.True(_reachability.IsKnownUnreachable("A"));
        Assert.Equal(s_now, _reachability.LastProbedAt);
        CertificationAuthorityReachability corrected = Assert.Single(_reachability.Current);
        Assert.Equal("a", corrected.Name);
        Assert.Equal(s_now.AddSeconds(30), corrected.ProbedAt);
    }

    [Fact]
    public void Known_unreachable_Certification_Authorities_are_all_still_tried_when_no_other_is_left()
    {
        _reachability.Record(
            [
                CertificationAuthorityReachability.Unreachable("A", s_now, "down"),
                CertificationAuthorityReachability.Unreachable("B", s_now, "down"),
            ],
            s_now);

        IReadOnlyList<string> order = Choice.Order(["A", "B"]);

        Assert.Equal(["A", "B"], order.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void The_reachable_Certification_Authorities_are_tried_in_a_different_order_from_one_submission_to_the_next()
    {
        // Every node of a farm spreads its submissions without sharing state (ADR 0005): in the
        // order the directory lists them, every submission would go to the first. Two names in a
        // hundred tries come out in one order only with a chance of 2 in 2^100.
        HashSet<string> firsts = [.. Enumerable.Range(0, 100).Select(_ => Choice.Order(["A", "B"])[0])];

        Assert.Equal(["A", "B"], firsts.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void The_unreachable_Certification_Authorities_are_tried_in_a_different_order_from_one_submission_to_the_next()
    {
        _reachability.Record(
            [
                CertificationAuthorityReachability.Unreachable("A", s_now, "down"),
                CertificationAuthorityReachability.Unreachable("B", s_now, "down"),
            ],
            s_now);

        HashSet<string> firstsAfterTheReachableOne = [.. Enumerable.Range(0, 100).Select(_ => Choice.Order(["A", "B", "C"])[1])];

        Assert.Equal(["A", "B"], firstsAfterTheReachableOne.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_probe_that_reaches_the_Certification_Authority_again_replaces_what_a_submission_said()
    {
        _reachability.MarkUnreachable("A", s_now, "down");

        _reachability.Record([CertificationAuthorityReachability.Reached("A", s_now.AddMinutes(1), [], loaded: null)], s_now.AddMinutes(1));

        Assert.False(_reachability.IsKnownUnreachable("A"));
    }
}
