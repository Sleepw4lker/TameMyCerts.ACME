using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.NetworkInformation;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Reads the addresses of the host's network interfaces, and holds the reading briefly: until the
/// operating system reports an address change, or a minute has passed, whichever is first.
/// </summary>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public sealed class PlatformHostAddressSource : IHostAddressSource, IDisposable
{
    private static readonly TimeSpan s_lifetime = TimeSpan.FromMinutes(1);

    private readonly TimeProvider _clock;
    private readonly Lock _gate = new();
    private readonly NetworkAddressChangedEventHandler _changed;

    private IReadOnlyCollection<IPAddress>? _addresses;
    private long _readAt;

    /// <summary>Starts listening for address changes.</summary>
    /// <param name="clock">Measures how long a reading has been held, by its monotonic timestamp, which a clock set back does not move.</param>
    public PlatformHostAddressSource(TimeProvider clock)
    {
        _clock = clock;
        _changed = (_, _) =>
        {
            lock (_gate)
            {
                _addresses = null;
            }
        };

        NetworkChange.NetworkAddressChanged += _changed;
    }

    /// <inheritdoc/>
    public IReadOnlyCollection<IPAddress> Current()
    {
        lock (_gate)
        {
            if (_addresses is null || _clock.GetElapsedTime(_readAt) > s_lifetime)
            {
                _addresses =
                [
                    .. NetworkInterface.GetAllNetworkInterfaces()
                        .SelectMany(nic => nic.GetIPProperties().UnicastAddresses)
                        .Select(unicast => unicast.Address),
                ];
                _readAt = _clock.GetTimestamp();
            }

            return _addresses;
        }
    }

    /// <summary>Stops listening for address changes.</summary>
    public void Dispose() => NetworkChange.NetworkAddressChanged -= _changed;
}
