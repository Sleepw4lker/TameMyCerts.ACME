namespace TameMyCerts.Acme.CertificationAuthority.Interop;

/// <summary>
/// <c>ICertAdmin2</c>, bound to one Certification Authority for one operation. Only the officer
/// operations (ADR 0004): nothing here needs CA Administrator rights.
/// </summary>
public interface ICertificateAdministrationInterop : IDisposable
{
    /// <summary>Revokes an issued certificate in the CA database.</summary>
    /// <param name="serialNumber">The serial number in hex, spelt as the CA database holds it.</param>
    /// <param name="reason">The CRL reason code (<c>CRL_REASON_*</c>).</param>
    /// <param name="revocationDate">When the revocation takes effect; a zero date means the CA's own clock.</param>
    void RevokeCertificate(string serialNumber, int reason, DateTime revocationDate);

    /// <summary>
    /// One property of the CA, read over the administration connection: a read that changes nothing
    /// at the CA and is what the administration probe asks for.
    /// </summary>
    object GetCertificationAuthorityProperty(int propertyId, int propertyIndex, int propertyType);
}
