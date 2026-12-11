using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Tests.RateLimiting;

/// <summary>
/// The fixed windows every limit counts in: a window opens with the first request of its partition,
/// a refusal is told exactly how long is left in it (RFC 8555 §6.6), the next window starts with
/// every permit back, ended windows are evicted, and requests in flight together never get more
/// than the permit limit. A window is judged against the policy in force when it is asked, so a
/// reload reaches open windows and resets none. Every case runs on a fake clock, so every time left
/// is exact.
/// </summary>
public sealed class FixedWindowPartitionsTests
{
    private const string Key = "192.0.2.1";

    private static readonly TimeSpan s_hour = TimeSpan.FromHours(1);

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));

    private FixedWindowPartitions Windows(int permitLimit = 1, TimeSpan? window = null)
    {
        RateLimitPolicyOptions policy = new() { PermitLimit = permitLimit, Window = window ?? s_hour };

        return new FixedWindowPartitions(_clock, () => policy);
    }

    [Fact]
    public void A_refusal_at_the_start_of_the_window_is_told_the_whole_window()
    {
        using FixedWindowPartitions windows = Windows();
        Assert.True(windows.TryAcquire(Key, 1, out TimeSpan granted));

        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan timeLeft));
        Assert.Equal(TimeSpan.Zero, granted);
        Assert.Equal(s_hour, timeLeft);
    }

    [Fact]
    public void A_refusal_in_the_middle_of_the_window_is_told_the_time_left()
    {
        using FixedWindowPartitions windows = Windows();
        windows.TryAcquire(Key, 1, out _);
        _clock.Advance(TimeSpan.FromMinutes(23) + TimeSpan.FromSeconds(7));

        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan timeLeft));
        Assert.Equal(TimeSpan.FromMinutes(36) + TimeSpan.FromSeconds(53), timeLeft);
    }

    [Fact]
    public void A_refusal_at_the_last_tick_of_the_window_is_told_one_tick()
    {
        using FixedWindowPartitions windows = Windows();
        windows.TryAcquire(Key, 1, out _);
        _clock.Advance(s_hour - TimeSpan.FromTicks(1));

        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan timeLeft));
        Assert.Equal(TimeSpan.FromTicks(1), timeLeft);
    }

    [Fact]
    public void A_permit_is_granted_at_the_exact_end_of_the_window()
    {
        using FixedWindowPartitions windows = Windows();
        windows.TryAcquire(Key, 1, out _);
        _clock.Advance(s_hour);

        Assert.True(windows.TryAcquire(Key, 1, out TimeSpan timeLeft));
        Assert.Equal(TimeSpan.Zero, timeLeft);
    }

    // The window opens ten minutes after the last sweep, so at its end no sweep is due and the
    // request itself has to judge the window over: the edge is the request path's, not the sweep's.
    [Fact]
    public void A_window_no_sweep_has_evicted_grants_a_permit_at_its_exact_end()
    {
        using FixedWindowPartitions windows = Windows();
        _clock.Advance(TimeSpan.FromMinutes(10));
        windows.TryAcquire(Key, 1, out _);
        _clock.Advance(TimeSpan.FromMinutes(50));
        windows.TryAcquire("192.0.2.2", 1, out _);
        Assert.Equal(2, windows.Count);
        _clock.Advance(TimeSpan.FromMinutes(10));

        Assert.True(windows.TryAcquire(Key, 1, out TimeSpan granted));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan fresh));
        Assert.Equal(TimeSpan.Zero, granted);
        Assert.Equal(s_hour, fresh);
    }

    [Fact]
    public void A_window_no_sweep_has_evicted_refuses_at_its_last_tick_with_one_tick_left()
    {
        using FixedWindowPartitions windows = Windows();
        _clock.Advance(TimeSpan.FromMinutes(10));
        windows.TryAcquire(Key, 1, out _);
        _clock.Advance(TimeSpan.FromMinutes(50));
        windows.TryAcquire("192.0.2.2", 1, out _);
        Assert.Equal(2, windows.Count);
        _clock.Advance(TimeSpan.FromMinutes(10) - TimeSpan.FromTicks(1));

        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan timeLeft));
        Assert.Equal(TimeSpan.FromTicks(1), timeLeft);
    }

    [Fact]
    public void The_next_window_starts_fresh_with_every_permit_and_its_own_full_length()
    {
        using FixedWindowPartitions windows = Windows(permitLimit: 2);
        windows.TryAcquire(Key, 2, out _);
        _clock.Advance(s_hour + TimeSpan.FromMinutes(10));

        Assert.True(windows.TryAcquire(Key, 1, out _));
        Assert.True(windows.TryAcquire(Key, 1, out _));
        _clock.Advance(TimeSpan.FromMinutes(15));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan timeLeft));

        // The new window opened with the first request after the old one ended, not on a grid.
        Assert.Equal(TimeSpan.FromMinutes(45), timeLeft);
    }

    [Fact]
    public void Several_permits_are_taken_all_or_none()
    {
        using FixedWindowPartitions windows = Windows(permitLimit: 5);
        windows.TryAcquire(Key, 3, out _);
        _clock.Advance(TimeSpan.FromMinutes(1));

        Assert.False(windows.TryAcquire(Key, 3, out TimeSpan timeLeft));
        Assert.Equal(TimeSpan.FromMinutes(59), timeLeft);
        Assert.True(windows.TryAcquire(Key, 2, out _));
        Assert.False(windows.TryAcquire(Key, 1, out _));
    }

    [Fact]
    public void Each_partition_key_has_a_window_of_its_own()
    {
        using FixedWindowPartitions windows = Windows();
        windows.TryAcquire(Key, 1, out _);
        _clock.Advance(TimeSpan.FromMinutes(20));

        Assert.True(windows.TryAcquire("192.0.2.2", 1, out _));
        _clock.Advance(TimeSpan.FromMinutes(5));
        Assert.False(windows.TryAcquire("192.0.2.2", 1, out TimeSpan other));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan first));
        Assert.Equal(TimeSpan.FromMinutes(55), other);
        Assert.Equal(TimeSpan.FromMinutes(35), first);
    }

    [Fact]
    public void The_look_is_told_the_same_time_left_as_the_take_and_neither_takes_from_a_spent_window()
    {
        using FixedWindowPartitions windows = Windows();
        windows.TryAcquire(Key, 1, out _);
        _clock.Advance(TimeSpan.FromMinutes(42));

        Assert.True(windows.IsSpent(Key, out TimeSpan looked));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan taken));
        Assert.Equal(TimeSpan.FromMinutes(18), looked);
        Assert.Equal(looked, taken);
    }

    [Fact]
    public void The_look_finds_no_window_spent_where_none_was_opened_or_permits_are_left_or_it_has_ended()
    {
        using FixedWindowPartitions windows = Windows(permitLimit: 2);

        Assert.False(windows.IsSpent(Key, out TimeSpan none));
        Assert.Equal(0, windows.Count);

        windows.TryAcquire(Key, 1, out _);
        Assert.False(windows.IsSpent(Key, out TimeSpan left));

        windows.TryAcquire(Key, 1, out _);
        _clock.Advance(s_hour - TimeSpan.FromTicks(1));
        Assert.True(windows.IsSpent(Key, out TimeSpan lastTick));

        _clock.Advance(TimeSpan.FromTicks(1));
        Assert.False(windows.IsSpent(Key, out TimeSpan ended));

        Assert.Equal(TimeSpan.Zero, none);
        Assert.Equal(TimeSpan.Zero, left);
        Assert.Equal(TimeSpan.FromTicks(1), lastTick);
        Assert.Equal(TimeSpan.Zero, ended);
    }

    [Fact]
    public void Nothing_is_refused_or_held_while_limiting_is_switched_off()
    {
        RateLimitPolicyOptions? policy = new() { PermitLimit = 1, Window = s_hour };
        using FixedWindowPartitions windows = new(_clock, () => policy);
        windows.TryAcquire(Key, 1, out _);
        policy = null;

        Assert.False(windows.IsSpent(Key, out TimeSpan looked));
        Assert.True(windows.TryAcquire(Key, 1, out TimeSpan taken));
        Assert.True(windows.TryAcquire("192.0.2.2", 1, out _));
        Assert.Equal(TimeSpan.Zero, looked);
        Assert.Equal(TimeSpan.Zero, taken);
        Assert.Equal(1, windows.Count);
    }

    [Fact]
    public void Limiting_switched_off_and_on_again_finds_the_open_windows_as_they_were()
    {
        RateLimitPolicyOptions? policy = new() { PermitLimit = 1, Window = s_hour };
        using FixedWindowPartitions windows = new(_clock, () => policy);
        windows.TryAcquire(Key, 1, out _);
        policy = null;
        _clock.Advance(TimeSpan.FromMinutes(10));
        windows.TryAcquire(Key, 1, out _);

        policy = new() { PermitLimit = 1, Window = s_hour };

        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan timeLeft));
        Assert.Equal(TimeSpan.FromMinutes(50), timeLeft);
    }

    [Fact]
    public void A_policy_read_again_with_the_same_values_leaves_every_window_its_count_and_time_left()
    {
        RateLimitPolicyOptions policy = new() { PermitLimit = 2, Window = s_hour };
        using FixedWindowPartitions windows = new(_clock, () => policy);
        windows.TryAcquire(Key, 1, out _);
        windows.TryAcquire("192.0.2.2", 2, out _);
        _clock.Advance(TimeSpan.FromMinutes(20));

        policy = new() { PermitLimit = 2, Window = s_hour };

        Assert.Equal(2, windows.Count);
        Assert.True(windows.IsSpent("192.0.2.2", out TimeSpan spent));
        Assert.True(windows.TryAcquire(Key, 1, out _));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan timeLeft));
        Assert.Equal(TimeSpan.FromMinutes(40), spent);
        Assert.Equal(TimeSpan.FromMinutes(40), timeLeft);
    }

    [Fact]
    public void A_limit_lowered_below_what_a_window_took_refuses_at_once_with_the_time_left_unchanged()
    {
        RateLimitPolicyOptions policy = new() { PermitLimit = 5, Window = s_hour };
        using FixedWindowPartitions windows = new(_clock, () => policy);
        windows.TryAcquire(Key, 4, out _);
        _clock.Advance(TimeSpan.FromMinutes(20));

        policy = new() { PermitLimit = 2, Window = s_hour };

        Assert.True(windows.IsSpent(Key, out TimeSpan looked));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan taken));
        Assert.Equal(TimeSpan.FromMinutes(40), looked);
        Assert.Equal(TimeSpan.FromMinutes(40), taken);

        // The refusals took nothing: raised back, the window has exactly the one permit it had left.
        policy = new() { PermitLimit = 5, Window = s_hour };
        Assert.False(windows.IsSpent(Key, out _));
        Assert.True(windows.TryAcquire(Key, 1, out _));
        Assert.False(windows.TryAcquire(Key, 1, out _));
    }

    [Fact]
    public void A_limit_raised_grants_at_once_in_a_spent_window_and_only_the_difference()
    {
        RateLimitPolicyOptions policy = new() { PermitLimit = 2, Window = s_hour };
        using FixedWindowPartitions windows = new(_clock, () => policy);
        windows.TryAcquire(Key, 2, out _);
        _clock.Advance(TimeSpan.FromMinutes(15));
        Assert.False(windows.TryAcquire(Key, 1, out _));

        policy = new() { PermitLimit = 3, Window = s_hour };

        Assert.False(windows.IsSpent(Key, out _));
        Assert.True(windows.TryAcquire(Key, 1, out TimeSpan granted));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan timeLeft));
        Assert.Equal(TimeSpan.Zero, granted);
        Assert.Equal(TimeSpan.FromMinutes(45), timeLeft);
    }

    [Fact]
    public void A_window_shortened_so_that_its_end_has_passed_is_over_and_the_next_request_opens_a_fresh_one()
    {
        RateLimitPolicyOptions policy = new() { PermitLimit = 1, Window = s_hour };
        using FixedWindowPartitions windows = new(_clock, () => policy);
        windows.TryAcquire(Key, 1, out _);
        _clock.Advance(TimeSpan.FromMinutes(30));

        policy = new() { PermitLimit = 1, Window = TimeSpan.FromMinutes(20) };

        Assert.False(windows.IsSpent(Key, out TimeSpan looked));
        Assert.True(windows.TryAcquire(Key, 1, out _));
        _clock.Advance(TimeSpan.FromMinutes(5));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan timeLeft));
        Assert.Equal(TimeSpan.Zero, looked);

        // The fresh window opened with the request, and lasts the shorter window from there.
        Assert.Equal(TimeSpan.FromMinutes(15), timeLeft);
    }

    [Fact]
    public void A_window_shortened_brings_the_sweep_forward_and_it_evicts_the_windows_already_over()
    {
        RateLimitPolicyOptions policy = new() { PermitLimit = 1, Window = s_hour };
        using FixedWindowPartitions windows = new(_clock, () => policy);
        windows.TryAcquire("192.0.2.1", 1, out _);
        windows.TryAcquire("192.0.2.2", 1, out _);
        _clock.Advance(TimeSpan.FromMinutes(25));
        windows.TryAcquire("192.0.2.3", 1, out _);
        Assert.Equal(3, windows.Count);

        // Under the hour no sweep would be due for another 35 minutes. Under 20 minutes one is due
        // now, and it judges the first two as over and the third, five minutes old, as open.
        policy = new() { PermitLimit = 1, Window = TimeSpan.FromMinutes(20) };
        _clock.Advance(TimeSpan.FromMinutes(5));
        windows.TryAcquire("192.0.2.4", 1, out _);

        Assert.Equal(2, windows.Count);
        Assert.True(windows.IsSpent("192.0.2.3", out TimeSpan third));
        Assert.Equal(TimeSpan.FromMinutes(15), third);
    }

    [Fact]
    public void A_window_lengthened_extends_every_open_window_by_the_difference()
    {
        RateLimitPolicyOptions policy = new() { PermitLimit = 1, Window = s_hour };
        using FixedWindowPartitions windows = new(_clock, () => policy);
        windows.TryAcquire(Key, 1, out _);
        _clock.Advance(TimeSpan.FromMinutes(50));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan before));

        policy = new() { PermitLimit = 1, Window = TimeSpan.FromHours(3) };

        Assert.True(windows.IsSpent(Key, out TimeSpan looked));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan after));
        _clock.Advance(TimeSpan.FromMinutes(10));
        Assert.False(windows.TryAcquire(Key, 1, out TimeSpan atTheOldEnd));
        Assert.Equal(TimeSpan.FromMinutes(10), before);
        Assert.Equal(TimeSpan.FromMinutes(130), looked);
        Assert.Equal(TimeSpan.FromMinutes(130), after);
        Assert.Equal(TimeSpan.FromMinutes(120), atTheOldEnd);
    }

    [Fact]
    public void A_window_lengthened_defers_the_sweep_and_it_does_not_evict_the_windows_it_extended()
    {
        RateLimitPolicyOptions policy = new() { PermitLimit = 1, Window = s_hour };
        using FixedWindowPartitions windows = new(_clock, () => policy);
        windows.TryAcquire("192.0.2.1", 1, out _);
        _clock.Advance(TimeSpan.FromMinutes(50));
        windows.TryAcquire("192.0.2.2", 1, out _);

        policy = new() { PermitLimit = 1, Window = TimeSpan.FromHours(3) };

        // An hour after the limiter was made, when the hour would have swept the first window: no
        // sweep is due under three hours, so nothing is evicted.
        _clock.Advance(TimeSpan.FromMinutes(10));
        windows.TryAcquire("192.0.2.3", 1, out _);
        Assert.Equal(3, windows.Count);

        // Three hours after the limiter was made the sweep runs. The first window has ended under
        // three hours too and goes; the second, opened 50 minutes in, has 50 minutes left and stays.
        _clock.Advance(TimeSpan.FromHours(2));
        windows.TryAcquire("192.0.2.4", 1, out _);
        Assert.Equal(3, windows.Count);
        Assert.False(windows.IsSpent("192.0.2.1", out _));
        Assert.True(windows.IsSpent("192.0.2.2", out TimeSpan second));
        Assert.Equal(TimeSpan.FromMinutes(50), second);
    }

    [Fact]
    public void Requests_racing_reloads_of_the_permit_limit_are_never_granted_more_than_the_larger_limit()
    {
        // Every request reads a different limit from the one before it, the most a reload can race:
        // the first five fit under both, and only requests that read nine get the four more.
        const int requests = 64;
        RateLimitPolicyOptions lower = new() { PermitLimit = 5, Window = s_hour };
        RateLimitPolicyOptions higher = new() { PermitLimit = 9, Window = s_hour };
        int reads = 0;
        using FixedWindowPartitions windows = new(_clock, () => Interlocked.Increment(ref reads) % 2 == 0 ? higher : lower);
        using Barrier start = new(requests);
        bool[] granted = new bool[requests];
        var timesLeft = new TimeSpan[requests];
        Thread[] threads = [.. Enumerable.Range(0, requests).Select(request => new Thread(() =>
        {
            start.SignalAndWait();
            granted[request] = windows.TryAcquire(Key, 1, out timesLeft[request]);
        }))];

        foreach (Thread thread in threads)
        {
            thread.Start();
        }

        foreach (Thread thread in threads)
        {
            thread.Join();
        }

        Assert.Equal(higher.PermitLimit, granted.Count(isGranted => isGranted));
        Assert.Equal(requests - higher.PermitLimit, timesLeft.Count(timeLeft => timeLeft == s_hour));
        Assert.Equal(requests, reads);
    }

    [Fact]
    public void Ended_windows_are_evicted_once_a_window_has_passed_since_the_last_sweep()
    {
        using FixedWindowPartitions windows = Windows();
        windows.TryAcquire("192.0.2.1", 1, out _);
        windows.TryAcquire("192.0.2.2", 1, out _);
        _clock.Advance(TimeSpan.FromMinutes(30));
        windows.TryAcquire("192.0.2.3", 1, out _);
        Assert.Equal(3, windows.Count);

        // One window after the limiter was made: the two oldest have ended, the third has not.
        _clock.Advance(TimeSpan.FromMinutes(30));
        windows.TryAcquire("192.0.2.4", 1, out _);
        Assert.Equal(2, windows.Count);

        // No sweep is due again until a further window has passed, so the third stays held after
        // it ends; the next sweep takes it, and the fourth too once that has ended.
        _clock.Advance(TimeSpan.FromMinutes(45));
        windows.TryAcquire("192.0.2.5", 1, out _);
        Assert.Equal(3, windows.Count);

        _clock.Advance(TimeSpan.FromMinutes(15));
        windows.TryAcquire("192.0.2.6", 1, out _);
        Assert.Equal(2, windows.Count);
    }

    [Fact]
    public void Requests_in_flight_together_on_one_partition_are_granted_exactly_the_permit_limit()
    {
        // Threads of their own, released together, so that every request is in flight at once
        // however few threads the pool has to hand.
        const int permitLimit = 7;
        const int requests = 32;
        using FixedWindowPartitions windows = Windows(permitLimit: permitLimit);
        using Barrier start = new(requests);
        bool[] granted = new bool[requests];
        var timesLeft = new TimeSpan[requests];
        Thread[] threads = [.. Enumerable.Range(0, requests).Select(request => new Thread(() =>
        {
            start.SignalAndWait();
            granted[request] = windows.TryAcquire(Key, 1, out timesLeft[request]);
        }))];

        foreach (Thread thread in threads)
        {
            thread.Start();
        }

        foreach (Thread thread in threads)
        {
            thread.Join();
        }

        Assert.Equal(permitLimit, granted.Count(isGranted => isGranted));
        Assert.Equal(requests - permitLimit, timesLeft.Count(timeLeft => timeLeft == s_hour));
    }

    [Fact]
    public void A_disposed_set_of_windows_holds_none_and_answers_no_more()
    {
        FixedWindowPartitions windows = Windows();
        windows.TryAcquire(Key, 1, out _);

        windows.Dispose();

        Assert.Equal(0, windows.Count);
        Assert.Throws<ObjectDisposedException>(() => windows.TryAcquire(Key, 1, out _));
        Assert.Throws<ObjectDisposedException>(() => windows.IsSpent(Key, out _));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public void A_permit_count_below_one_is_refused_and_neither_opens_nor_credits_a_window(int permitCount)
    {
        using FixedWindowPartitions windows = Windows();
        windows.TryAcquire(Key, 1, out _);

        Assert.Throws<ArgumentOutOfRangeException>(() => windows.TryAcquire(Key, permitCount, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => windows.TryAcquire("192.0.2.2", permitCount, out _));
        Assert.False(windows.TryAcquire(Key, 1, out _));
        Assert.Equal(1, windows.Count);
    }

    [Fact]
    public void The_clock_and_the_policy_are_required()
    {
        Assert.Throws<ArgumentNullException>(() => new FixedWindowPartitions(null!, () => null));
        Assert.Throws<ArgumentNullException>(() => new FixedWindowPartitions(_clock, null!));
    }
}
