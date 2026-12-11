namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// A call to a Certification Authority was not made: every one of the calls the ACME Server allows
/// in flight to that Certification Authority was still busy after the longest wait
/// (<see cref="CertificationAuthorityCallLimit.MaximumWait"/>). Nothing was sent, so nothing exists
/// at the Certification Authority and the same call may be made again, or made to another
/// Certification Authority (ADR 0061). The Certification Authority answered everything it was
/// asked, so this says nothing against its reachability.
/// </summary>
public sealed class CertificationAuthorityBusyException : Exception
{
    /// <summary>Creates the exception without a message.</summary>
    public CertificationAuthorityBusyException()
    {
    }

    /// <inheritdoc cref="CertificationAuthorityBusyException()"/>
    public CertificationAuthorityBusyException(string message)
        : base(message)
    {
    }

    /// <inheritdoc cref="CertificationAuthorityBusyException()"/>
    public CertificationAuthorityBusyException(string message, Exception? innerException)
        : base(message, innerException)
    {
    }
}
