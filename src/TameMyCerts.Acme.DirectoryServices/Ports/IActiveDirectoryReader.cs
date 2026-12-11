namespace TameMyCerts.Acme.DirectoryServices.Ports;

/// <summary>
/// The port onto Active Directory: the enrollment-service and Certificate Template objects under
/// the Public Key Services container, as the directory holds them.
/// </summary>
/// <remarks>
/// The adapter behind this port speaks LDAP and is excluded from coverage because it contains no
/// logic (ADR 0010). Everything it returns is a fact the directory stores — a <c>cn</c>, a flags
/// value, the bytes of a security descriptor — and everything decided from those facts is decided
/// above it, where it is covered.
/// </remarks>
public interface IActiveDirectoryReader
{
    /// <summary>
    /// Reads every enrollment service and Certificate Template object under the Public Key Services
    /// container, in one go, for the catalog to build its view from.
    /// </summary>
    Task<ActiveDirectorySnapshot> ReadAsync(CancellationToken cancellationToken);
}
