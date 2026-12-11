using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Ports;

/// <summary>
/// The port onto the host's own certificate store, for the one thing the ACME Server keeps a
/// private key for: putting a Request Agent Signature on a submission.
/// </summary>
/// <remarks>
/// <para>
/// Which certificate signs is decided above this port, by
/// <see cref="RequestAgentCertificateSelection"/>. The adapter reads and signs, and judges nothing.
/// </para>
/// <para>
/// One store only, the local machine's personal store. A certificate elsewhere is not found, and
/// that is a documented limit rather than an omission: the machine store is where machine
/// autoenrollment puts a certificate and where a private key's permissions can be managed for the
/// identity a web application runs as.
/// </para>
/// </remarks>
public interface IRequestAgentCertificateStore
{
    /// <summary>
    /// Every certificate in the store that could be a Request Agent Certificate, described by the
    /// facts selection decides from. Expired and unusable certificates are included: judging them
    /// is not the adapter's business, and a certificate held back by an unreadable private key is
    /// something the readiness report reports rather than something to hide.
    /// </summary>
    /// <returns>The candidates, in no particular order; empty when the store holds none.</returns>
    /// <exception cref="InvalidOperationException">The store itself could not be read.</exception>
    IReadOnlyList<RequestAgentCertificate> ReadCandidates();

    /// <summary>
    /// Wraps a certificate signing request in a PKCS#7 signed by the named certificate's private
    /// key, which is what a Certificate Template demanding an authorized signature accepts.
    /// </summary>
    /// <param name="thumbprint">
    /// The certificate to sign with, named as <see cref="RequestAgentCertificate.Thumbprint"/>
    /// spells it.
    /// </param>
    /// <param name="certificateSigningRequestDer">
    /// The client's request, DER encoded. It is signed over, never re-created: the client's private
    /// key is not needed and is not held.
    /// </param>
    /// <returns>The DER encoded PKCS#7, carrying the request unchanged inside it.</returns>
    /// <exception cref="InvalidOperationException">
    /// The certificate is no longer in the store, or its private key could not be used — which a
    /// renewal between discovery and this submission can cause.
    /// </exception>
    byte[] SignRequest(string thumbprint, byte[] certificateSigningRequestDer);
}
