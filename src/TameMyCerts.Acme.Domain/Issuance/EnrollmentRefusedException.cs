namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// A Certification Authority refused to let the Enrollment Identity submit anything: it does not
/// grant Enroll ("Request Certificates") on itself, or its DCOM layer denied access before any
/// interface was reached. An answer from a reachable Certification Authority, not a transport
/// failure, and about this one Certification Authority's permission rather than the request, so
/// the next publisher is tried and this one is not marked unreachable (ADR 0061). The HRESULT the
/// Certification Authority answered with is <see cref="Exception.HResult"/>.
/// </summary>
public sealed class EnrollmentRefusedException : Exception
{
    /// <summary>Creates the exception with a message naming the Certification Authority and the permission.</summary>
    public EnrollmentRefusedException()
    {
    }

    /// <inheritdoc cref="EnrollmentRefusedException()"/>
    public EnrollmentRefusedException(string message)
        : base(message)
    {
    }

    /// <inheritdoc cref="EnrollmentRefusedException()"/>
    public EnrollmentRefusedException(string message, Exception? innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Creates the exception carrying the HRESULT the Certification Authority answered with.</summary>
    public EnrollmentRefusedException(string message, int hresult, Exception? innerException)
        : base(message, innerException)
    {
        HResult = hresult;
    }
}
