using TameMyCerts.Acme.Server.Health;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for the HTTPS binding of the host: a certificate a year from the harness's start,
/// unless a test presents another or makes the binding fail to answer.
/// </summary>
public sealed class FakeHttpsCertificateReader : IHttpsCertificateReader
{
    public HttpsCertificate Certificate { get; set; } = new("5D8C3A1E9F0B2C4D6E8F1A3B5C7D9E0F1A2B3C4D", new DateTime(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc));

    /// <summary>What reading the binding throws, or null for a binding that answers.</summary>
    public Exception? Failure { get; set; }

    /// <summary>Every base URL the binding was read for.</summary>
    public List<Uri> Reads { get; } = [];

    public Task<HttpsCertificate> ReadAsync(Uri baseUrl, CancellationToken cancellationToken)
    {
        Reads.Add(baseUrl);

        return Failure is Exception failure ? Task.FromException<HttpsCertificate>(failure) : Task.FromResult(Certificate);
    }
}
