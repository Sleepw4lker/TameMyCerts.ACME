namespace TameMyCerts.Acme.Domain.Renewal;

/// <summary>
/// How far the Admin Events about a certificate that was not renewed have gone, kept on its
/// Issuance Record so that a certificate is written about at most three times in its life, whatever
/// restarts and nodes come between (ADR 0009). Stored by name: the documented query for the
/// certificates not renewed reads these words.
/// </summary>
public enum RenewalNotice
{
    /// <summary>Nothing has been written: the certificate is not overdue, or not yet looked at.</summary>
    None,

    /// <summary>Its renewal is overdue, and Admin Event 6606 (or the summary 6610) said so.</summary>
    Overdue,

    /// <summary>It expires within seven days, not renewed, and Admin Event 6607 (or the summary 6611) said so.</summary>
    Expiring,

    /// <summary>It expired, not renewed, and Admin Event 6608 (or the summary 6612) said so. Nothing more is written about it.</summary>
    Expired,

    /// <summary>It was renewed or revoked. Nothing more is written about it.</summary>
    Resolved,
}
