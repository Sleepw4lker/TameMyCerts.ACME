using System.Security.Cryptography;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// A certificate the Certification Authority returned above an issued certificate, up to but not
/// including the self-signed root unless that root issued the certificate itself (ADR 0078), stored
/// once however many cached chains carry it (ADR 0022).
/// </summary>
/// <remarks>
/// It is identified by its SHA-256 thumbprint, never by its key identifier: a Certification
/// Authority renewed with the same key has two certificates with the same subject and the same key
/// identifier, and the issued certificate's authority key identifier matches both. Which of them
/// belongs above a certificate is what the Certification Authority returned with it, and that is
/// recorded on the Issuance Record as an ordered list of these thumbprints.
/// </remarks>
public sealed class ChainCertificate
{
    /// <summary>The length of a thumbprint: a SHA-256 hash.</summary>
    public const int ThumbprintLength = SHA256.HashSizeInBytes;

    /// <summary>The SHA-256 of <see cref="Certificate"/>: the key it is stored and found by.</summary>
    public required byte[] Thumbprint { get; init; }

    /// <summary>The certificate, DER-encoded, byte for byte as the Certification Authority returned it.</summary>
    public required byte[] Certificate { get; init; }

    /// <summary>The Chain Certificate of these DER bytes, keyed by their SHA-256.</summary>
    public static ChainCertificate Of(byte[] certificate) => new()
    {
        Thumbprint = SHA256.HashData(certificate),
        Certificate = certificate,
    };
}
