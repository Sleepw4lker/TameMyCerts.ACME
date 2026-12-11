using System.Net;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// What became of the last connection a Validation attempt made: which address it went to, whether
/// it was made, and how an earlier address of the same Connection Target failed, if one did.
/// <see cref="AddressFallback"/> fills it in; the validator that handed it down reads it once the
/// attempt has ended.
/// </summary>
/// <remarks>
/// The connection is made below the adapters, which report nothing but a stream or an exception,
/// so this is how the address family and the fallback from IPv6 to IPv4 reach the attempt's
/// outcome. Each hop of an <c>http-01</c> redirect chain replaces what the one before it left: the
/// report describes the connection the attempt ended on.
/// </remarks>
public sealed class ConnectionReport
{
    private readonly Lock _lock = new();
    private IPAddress? _address;
    private ValidationAttemptClass? _earlierAddressFailure;
    private bool _connected;

    /// <summary>The address the last connection went to; null when none was tried.</summary>
    public IPAddress? Address
    {
        get
        {
            lock (_lock)
            {
                return _address;
            }
        }
    }

    /// <summary>How the address tried before <see cref="Address"/> failed; null when there was none, or it did not fail.</summary>
    public ValidationAttemptClass? EarlierAddressFailure
    {
        get
        {
            lock (_lock)
            {
                return _earlierAddressFailure;
            }
        }
    }

    /// <summary>Whether the connection to <see cref="Address"/> was made.</summary>
    public bool Connected
    {
        get
        {
            lock (_lock)
            {
                return _connected;
            }
        }
    }

    /// <summary>A connection to <paramref name="address"/> is being tried, after one that failed as <paramref name="earlierFailure"/>, if any.</summary>
    internal void Trying(IPAddress address, ValidationAttemptClass? earlierFailure)
    {
        lock (_lock)
        {
            _address = address;
            _earlierAddressFailure = earlierFailure;
            _connected = false;
        }
    }

    /// <summary>The connection being tried was made.</summary>
    internal void Made()
    {
        lock (_lock)
        {
            _connected = true;
        }
    }
}
