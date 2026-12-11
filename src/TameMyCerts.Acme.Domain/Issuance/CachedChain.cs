namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// The chain of an issued certificate as it was delivered, kept for a limited time after issuance
/// so that the certificate resource answers without asking the Certification Authority, which is
/// the authoritative store (ADR 0022): the certificate itself, and the Chain Certificates above it
/// by thumbprint, in their order.
/// </summary>
/// <remarks>
/// A row of its own beside the Issuance Record, never a part of it: the cache sweep deletes it
/// whole when it falls due, and the rows leave in the order they were written, so that the pages
/// they held empty and the engine gives them back (ADR 0022). Discarding it from the Issuance
/// Record's own row would shrink that row and give nothing back until the record itself goes.
/// </remarks>
public sealed class CachedChain
{
    /// <summary>The identifier of the Issuance Record whose certificate this is: the key, and the record it goes with.</summary>
    public required string IssuanceRecordId { get; init; }

    /// <summary>The issued certificate, DER-encoded.</summary>
    public required byte[] Certificate { get; init; }

    /// <summary>
    /// The SHA-256 thumbprints of the Chain Certificates the Certification Authority returned with
    /// the certificate, in the order delivered, the certificate's issuer first, as one run of
    /// 32-byte values. For a certificate a root issued directly, the root alone. The order is held here, per
    /// certificate, not on the Chain Certificates: after a renewal with the same key the same
    /// certificate sits under different Chain Certificates depending on when it was issued.
    /// </summary>
    public required byte[] ChainCertificateThumbprints { get; init; }

    /// <summary>When the cached chain falls due for discarding: what the cache sweep ranges over, oldest first.</summary>
    public required DateTime CachedUntilUtc { get; init; }

    /// <summary>
    /// The chain as delivered for the certificate of <paramref name="record"/>, cached for
    /// <paramref name="lifetime"/> from issuance (ADR 0022). The Chain Certificates are stored
    /// once, apart from it. The due time is stored, so a later change to the configured lifetime
    /// reaches only the certificates issued after it.
    /// </summary>
    public static CachedChain Of(
        IssuanceRecord record,
        byte[] certificate,
        IReadOnlyList<ChainCertificate> chainCertificates,
        TimeSpan lifetime)
    {
        ArgumentNullException.ThrowIfNull(record);

        return new CachedChain
        {
            IssuanceRecordId = record.Id,
            Certificate = certificate,
            ChainCertificateThumbprints = [.. chainCertificates.SelectMany(chainCertificate => chainCertificate.Thumbprint)],
            CachedUntilUtc = record.IssuedAtUtc + lifetime,
        };
    }

    /// <summary>
    /// The thumbprints of the cached Chain Certificates, in the order delivered: what the Chain
    /// Certificates are looked up by.
    /// </summary>
    public IReadOnlyList<byte[]> ChainCertificateThumbprintList() =>
        [.. ChainCertificateThumbprints.Chunk(ChainCertificate.ThumbprintLength)];

    /// <summary>
    /// The chain as it was delivered at issuance, rebuilt from the cached certificate and the
    /// Chain Certificates found for its thumbprints. Null when one of the Chain Certificates is not
    /// among those given, which only a database someone edited leads to: then the Certification
    /// Authority is asked, as it is once the cache is gone.
    /// </summary>
    public string? PemChain(IEnumerable<ChainCertificate> chainCertificates)
    {
        var held = chainCertificates.ToDictionary(
            chainCertificate => Convert.ToHexString(chainCertificate.Thumbprint),
            chainCertificate => chainCertificate.Certificate,
            StringComparer.Ordinal);
        List<byte[]> chain = [Certificate];

        foreach (byte[] thumbprint in ChainCertificateThumbprintList())
        {
            if (!held.TryGetValue(Convert.ToHexString(thumbprint), out byte[]? certificate))
            {
                return null;
            }

            chain.Add(certificate);
        }

        return IssuedCertificate.PemChainOf(chain);
    }
}
