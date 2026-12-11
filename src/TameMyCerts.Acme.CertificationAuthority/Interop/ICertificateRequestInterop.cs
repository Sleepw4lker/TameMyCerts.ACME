namespace TameMyCerts.Acme.CertificationAuthority.Interop;

/// <summary>
/// <c>ICertRequest2</c>, bound to one Certification Authority for one operation. Every getter
/// reads the response cached on the object by the last <see cref="Submit"/>.
/// </summary>
public interface ICertificateRequestInterop : IDisposable
{
    /// <summary>Submits the request and returns the disposition code, which is where the verdict is: the call succeeds on a denial.</summary>
    int Submit(int flags, string request, string attributes);

    /// <summary>
    /// Fetches one request's outcome from the CA database by its request identifier, or — with a
    /// request identifier of -1 — by serial number, and returns its disposition code. The
    /// certificate is then read with <see cref="GetCertificate"/> as after a submission.
    /// </summary>
    int GetIssuedCertificate(int requestId, string serialNumber);

    /// <summary>The request identifier the CA assigned to the last submission.</summary>
    int GetRequestId();

    /// <summary>The HRESULT of the last operation at the CA.</summary>
    int GetLastStatus();

    /// <summary>
    /// The CA's own message about the last submission, in the CA's own locale. Null when certcli
    /// returns a NULL BSTR, which the runtime marshals as a null string.
    /// </summary>
    string? GetDispositionMessage();

    /// <summary>The text for an HRESULT, in this machine's locale, or null for a NULL BSTR. Local: no round trip.</summary>
    string? GetErrorMessageText(int status);

    /// <summary>The issued certificate, or with the chain flag the PKCS#7 the CA built, encoded as the flags say.</summary>
    string GetCertificate(int flags);

    /// <summary>One property of the CA, read over the connection: what a connect-only probe asks for.</summary>
    object GetCertificationAuthorityProperty(int propertyId, int propertyIndex, int propertyType);
}
