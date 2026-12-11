namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// A certificate fetched back from the Certification Authority by the coordinates on its Issuance
/// Record (ADR 0022): the certificate as the CA holds it, and the chain the CA built for it now.
/// </summary>
/// <remarks>
/// The chain is built at retrieval time, so after the Certification Authority renewed its own
/// certificate it may differ from the one delivered at issuance; the certificate itself is byte
/// for byte the one issued. As with a submission, the chain is unordered and includes the root,
/// and <see cref="IssuedCertificate"/> decides what a client is given.
/// </remarks>
/// <param name="Certificate">The certificate, DER encoded.</param>
/// <param name="Chain">The certificates in the chain the CA built, DER encoded, unordered, root included.</param>
public sealed record RetrievedCertificate(byte[] Certificate, IReadOnlyList<byte[]> Chain);
