using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Tests.RateLimiting;

/// <summary>
/// What disposing a limit releases when the host stops: the windows it holds. A limit never watches
/// the rate limiting configuration, since it reads it afresh on every request, so the options
/// monitor holds nothing that would keep it reachable.
/// </summary>
public sealed class RateLimiterDisposalTests
{
    [Fact]
    public async Task A_disposed_limiter_holds_no_windows_and_never_watched_the_configuration()
    {
        WatchedOptions options = new();
        NonceRateLimiter limiter = new(options, TimeProvider.System, NullLogger<NonceRateLimiter>.Instance);

        limiter.Dispose();

        Assert.False(options.Watched);
        await Assert.ThrowsAsync<ObjectDisposedException>(
            () => limiter.RefusalAsync("192.0.2.1", TestContext.Current.CancellationToken).AsTask());
    }

    /// <summary>The configuration, which records whether anything asked to watch it.</summary>
    private sealed class WatchedOptions : IOptionsMonitor<RateLimitingOptions>
    {
        public RateLimitingOptions CurrentValue { get; } = new();

        public bool Watched { get; private set; }

        public RateLimitingOptions Get(string? name) => CurrentValue;

        public IDisposable? OnChange(Action<RateLimitingOptions, string?> listener)
        {
            Watched = true;

            return null;
        }
    }
}
