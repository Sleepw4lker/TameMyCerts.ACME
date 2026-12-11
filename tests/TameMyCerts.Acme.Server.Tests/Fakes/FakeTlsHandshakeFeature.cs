using System.Security.Authentication;
using Microsoft.AspNetCore.Connections.Features;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for the TLS handshake of the connection a request arrived on, which the test server
/// has none of: it reports the protocol a test said was negotiated, and nothing else.
/// </summary>
public sealed class FakeTlsHandshakeFeature(SslProtocols protocol) : ITlsHandshakeFeature
{
    public SslProtocols Protocol { get; } = protocol;

    // The interface still declares the members .NET made obsolete in favour of the cipher suite; a
    // fake has to implement them, and nothing reads them.
#pragma warning disable SYSLIB0058

    public CipherAlgorithmType CipherAlgorithm => CipherAlgorithmType.None;

    public int CipherStrength => 0;

    public HashAlgorithmType HashAlgorithm => HashAlgorithmType.None;

    public int HashStrength => 0;

    public ExchangeAlgorithmType KeyExchangeAlgorithm => ExchangeAlgorithmType.None;

    public int KeyExchangeStrength => 0;
#pragma warning restore SYSLIB0058
}
