namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// A Certification Authority answered the Administration Probe and refused the Enrollment Identity
/// its administration interface: the identity does not hold "Issue and Manage Certificates"
/// (officer) there, the right revocation needs. An answer from a reachable Certification
/// Authority, not a network failure, so what it asks for is a permission on the Certification
/// Authority's Security tab and not an open port (ADR 0004).
/// </summary>
public sealed class AdministrationDeniedException : Exception
{
    /// <summary>Creates the exception with a message naming the Certification Authority and the permission.</summary>
    public AdministrationDeniedException(string message, Exception? innerException)
        : base(message, innerException)
    {
    }
}
