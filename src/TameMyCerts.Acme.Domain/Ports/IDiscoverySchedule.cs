namespace TameMyCerts.Acme.Domain.Ports;

/// <summary>How often discovery reads Active Directory again.</summary>
/// <remarks>
/// The next read is the earliest the Servable set can change on the directory's side, so this is
/// what a refusal for want of a Profile tells a client to wait (ADR 0055).
/// </remarks>
public interface IDiscoverySchedule
{
    /// <summary>How long a discovered view is served before Active Directory is read again, as now configured.</summary>
    TimeSpan RefreshInterval { get; }
}
