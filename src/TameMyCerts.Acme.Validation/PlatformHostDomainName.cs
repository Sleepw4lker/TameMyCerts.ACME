using System.Diagnostics.CodeAnalysis;
using System.Net.NetworkInformation;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Reads the DNS domain the host is a member of from the operating system, as it stands when asked.
/// </summary>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public sealed class PlatformHostDomainName : IHostDomainName
{
    /// <inheritdoc/>
    public string? DomainName =>
        IPGlobalProperties.GetIPGlobalProperties().DomainName.TrimEnd('.') is { Length: > 0 } domain ? domain : null;
}
