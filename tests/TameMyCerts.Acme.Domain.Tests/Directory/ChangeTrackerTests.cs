using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>The memory behind Discovery's change-only logging.</summary>
public sealed class ChangeTrackerTests
{
    private readonly ChangeTracker<string> _tracker = new();

    [Fact]
    public void The_first_observation_reports_everything_that_holds_as_appeared()
    {
        ObservedChange<string> change = _tracker.Observe(["a", "b"]);

        Assert.Equal(["a", "b"], change.Appeared);
        Assert.Empty(change.Cleared);
    }

    [Fact]
    public void Refuses_to_observe_nothing_rather_than_taking_it_for_an_empty_set()
    {
        Assert.Equal("current", Assert.Throws<ArgumentNullException>(() => _tracker.Observe(null!)).ParamName);
    }

    [Fact]
    public void A_key_that_keeps_holding_reports_nothing()
    {
        _tracker.Observe(["a"]);

        ObservedChange<string> change = _tracker.Observe(["a"]);

        Assert.Empty(change.Appeared);
        Assert.Empty(change.Cleared);
    }

    [Fact]
    public void A_key_that_stops_holding_is_reported_cleared_once()
    {
        _tracker.Observe(["a", "b"]);

        ObservedChange<string> cleared = _tracker.Observe(["b"]);
        ObservedChange<string> after = _tracker.Observe(["b"]);

        Assert.Equal(["a"], cleared.Cleared);
        Assert.Empty(cleared.Appeared);
        Assert.Empty(after.Cleared);
    }

    [Fact]
    public void A_key_that_returns_appears_again()
    {
        _tracker.Observe(["a"]);
        _tracker.Observe([]);

        ObservedChange<string> change = _tracker.Observe(["a"]);

        Assert.Equal(["a"], change.Appeared);
    }

    [Fact]
    public void A_key_given_twice_appears_once()
    {
        ObservedChange<string> change = _tracker.Observe(["a", "a"]);

        Assert.Equal(["a"], change.Appeared);
    }
}
