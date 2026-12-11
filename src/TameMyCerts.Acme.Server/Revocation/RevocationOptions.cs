namespace TameMyCerts.Acme.Server.Revocation;

/// <summary>
/// Whether this ACME Server revokes certificates at all (ADR 0004).
/// </summary>
/// <remarks>
/// Revocation is the one operation that needs more than Enroll: the Certificate Manager (officer)
/// right on the Certification Authority, and TCP 445 to every Certification Authority
/// (the administration library, <c>certadm.dll</c>, is part of Windows Server). A deployment that
/// does not want an HTTP-facing service holding that right leaves this off, and revokes with the
/// Certification Authority's own tools.
/// </remarks>
public sealed class RevocationOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Acme:Revocation";

    /// <summary>
    /// Whether <c>revokeCert</c> revokes, and whether the ACME Server revokes a certificate it
    /// issued and then rejected. Off: <c>revokeCert</c> answers <c>unauthorized</c>, and a
    /// certificate the server rejected is left for the administrator to revoke.
    /// </summary>
    public bool Enabled { get; set; }
}
