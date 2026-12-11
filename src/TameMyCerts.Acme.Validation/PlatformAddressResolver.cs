using System.Diagnostics.CodeAnalysis;
using System.Net;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Resolves a host name the way the ACME Server's own host does. Which of the addresses may be
/// connected to is <see cref="ValidationTargetPolicy"/>, decided above this adapter.
/// </summary>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public sealed class PlatformAddressResolver : IAddressResolver
{
    /// <inheritdoc/>
    public async Task<IReadOnlyList<IPAddress>> AddressesOfAsync(string host, CancellationToken cancellationToken)
    {
        return await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
    }
}
