using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.DirectoryServices.Configuration;

/// <summary>The refresh interval as <see cref="DiscoveryOptions"/> configure it, read afresh on each use.</summary>
public sealed class DiscoverySchedule(IOptionsMonitor<DiscoveryOptions> options) : IDiscoverySchedule
{
    /// <inheritdoc/>
    public TimeSpan RefreshInterval => options.CurrentValue.RefreshInterval;
}
