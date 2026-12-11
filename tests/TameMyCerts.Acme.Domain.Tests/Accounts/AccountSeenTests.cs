using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Domain.Tests.Accounts;

/// <summary>
/// When an Account was last seen, and when that makes it a Dormant Account (ADR 0021): the
/// granularity at which the time is written, and the three conditions that must all hold.
/// </summary>
public sealed class AccountSeenTests
{
    private static readonly DateTime s_now = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly TimeSpan s_dormancy = TimeSpan.FromDays(730);

    private static Account AccountSeenAt(DateTime lastSeenAtUtc) => new()
    {
        Id = "account-1",
        Thumbprint = "thumbprint-1",
        PublicKey = "{}",
        CreatedAtUtc = lastSeenAtUtc,
        LastSeenAtUtc = lastSeenAtUtc,
    };

    [Fact]
    public void A_request_within_a_day_of_the_stored_time_changes_nothing()
    {
        Account account = AccountSeenAt(s_now - Account.SeenGranularity);

        bool moved = account.MarkSeen(s_now);

        Assert.False(moved);
        Assert.Equal(s_now - Account.SeenGranularity, account.LastSeenAtUtc);
    }

    [Fact]
    public void A_request_more_than_a_day_after_the_stored_time_moves_it_to_now()
    {
        Account account = AccountSeenAt(s_now - Account.SeenGranularity - TimeSpan.FromTicks(1));

        bool moved = account.MarkSeen(s_now);

        Assert.True(moved);
        Assert.Equal(s_now, account.LastSeenAtUtc);
    }

    [Fact]
    public void An_Account_that_holds_nothing_and_was_last_seen_longer_ago_than_the_dormancy_period_is_dormant()
    {
        Account account = AccountSeenAt(s_now - s_dormancy - TimeSpan.FromTicks(1));

        Assert.True(account.IsDormant(holdsIssuanceRecord: false, holdsOrder: false, s_now, s_dormancy));
    }

    [Fact]
    public void An_Account_last_seen_exactly_the_dormancy_period_ago_is_not_yet_dormant()
    {
        Account account = AccountSeenAt(s_now - s_dormancy);

        Assert.False(account.IsDormant(holdsIssuanceRecord: false, holdsOrder: false, s_now, s_dormancy));
    }

    [Fact]
    public void An_Issuance_Record_alone_keeps_an_Account_from_being_dormant()
    {
        Account account = AccountSeenAt(s_now - s_dormancy - TimeSpan.FromDays(1));

        Assert.False(account.IsDormant(holdsIssuanceRecord: true, holdsOrder: false, s_now, s_dormancy));
    }

    [Fact]
    public void An_Order_alone_keeps_an_Account_from_being_dormant()
    {
        Account account = AccountSeenAt(s_now - s_dormancy - TimeSpan.FromDays(1));

        Assert.False(account.IsDormant(holdsIssuanceRecord: false, holdsOrder: true, s_now, s_dormancy));
    }

    [Fact]
    public void A_period_longer_than_the_calendar_means_never()
    {
        Account account = AccountSeenAt(DateTime.MinValue.AddDays(1));

        Assert.Equal(DateTime.MinValue, Account.DormantBefore(s_now, TimeSpan.MaxValue));
        Assert.False(account.IsDormant(holdsIssuanceRecord: false, holdsOrder: false, s_now, TimeSpan.MaxValue));
        Assert.Equal(s_now - s_dormancy, Account.DormantBefore(s_now, s_dormancy));
    }

    [Fact]
    public void A_deactivated_Account_follows_the_same_rule()
    {
        Account account = AccountSeenAt(s_now - s_dormancy - TimeSpan.FromDays(1));
        account.Deactivate();

        Assert.True(account.IsDormant(holdsIssuanceRecord: false, holdsOrder: false, s_now, s_dormancy));
    }
}
