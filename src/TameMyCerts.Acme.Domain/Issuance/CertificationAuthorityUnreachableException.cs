namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// A call to a Certification Authority failed in the transport and never reached it: the RPC
/// server is unavailable or too busy to take the call, the connection was refused or the host
/// cannot be routed to. Nothing was delivered, so nothing exists at the Certification Authority
/// for it and the same call may be made again (ADR 0061). Anything else a call can fail with is
/// not this: it is a fault to be fixed, not a wait. The HRESULT the transport failed with is
/// <see cref="Exception.HResult"/>.
/// </summary>
public sealed class CertificationAuthorityUnreachableException : Exception
{
    /// <summary>Creates the exception with a message naming the Certification Authority.</summary>
    public CertificationAuthorityUnreachableException()
    {
    }

    /// <inheritdoc cref="CertificationAuthorityUnreachableException()"/>
    public CertificationAuthorityUnreachableException(string message)
        : base(message)
    {
    }

    /// <inheritdoc cref="CertificationAuthorityUnreachableException()"/>
    public CertificationAuthorityUnreachableException(string message, Exception? innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Creates the exception carrying the HRESULT the transport failed with.</summary>
    public CertificationAuthorityUnreachableException(string message, int hresult, Exception? innerException)
        : base(message, innerException)
    {
        HResult = hresult;
    }
}
