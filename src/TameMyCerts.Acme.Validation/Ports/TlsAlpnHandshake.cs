using System.Security.Authentication;

namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>What one completed TLS handshake yielded, as <see cref="ITlsAlpnProbe"/> reports it.</summary>
/// <param name="NegotiatedProtocol">The application protocol the host agreed to, or null when it agreed to none.</param>
/// <param name="TlsVersion">The TLS version negotiated.</param>
/// <param name="Certificate">The DER encoding of the certificate the host presented, or null when it presented none.</param>
public sealed record TlsAlpnHandshake(string? NegotiatedProtocol, SslProtocols TlsVersion, byte[]? Certificate);
