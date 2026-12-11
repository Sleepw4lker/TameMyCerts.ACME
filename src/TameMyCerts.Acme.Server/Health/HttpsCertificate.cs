namespace TameMyCerts.Acme.Server.Health;

/// <summary>The certificate an HTTPS binding presents.</summary>
/// <param name="Thumbprint">Its SHA-1 thumbprint, uppercase hex, as the certificate store shows it.</param>
/// <param name="NotAfter">Its expiry, in UTC.</param>
public sealed record HttpsCertificate(string Thumbprint, DateTime NotAfter);
