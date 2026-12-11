namespace TameMyCerts.Acme.Server.RateLimiting;

/// <summary>One fixed window: how many requests one client address may make in it.</summary>
public sealed class RateLimitPolicyOptions
{
    /// <summary>How many requests one client address may make in a window.</summary>
    public int PermitLimit { get; set; }

    /// <summary>How long a window lasts.</summary>
    public TimeSpan Window { get; set; }
}
