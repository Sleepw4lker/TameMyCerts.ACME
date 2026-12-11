namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Reads the certificate this host's HTTPS binding presents for a host name, the way a client
/// sees it in the TLS handshake.
/// </summary>
public interface IHttpsCertificateReader
{
    /// <summary>
    /// Connects to this host on the port of <paramref name="baseUrl"/>, asks for its host name by
    /// Server Name Indication, and returns the certificate presented, without judging it.
    /// </summary>
    /// <exception cref="IOException">No binding answered, or the handshake failed.</exception>
    Task<HttpsCertificate> ReadAsync(Uri baseUrl, CancellationToken cancellationToken);
}
