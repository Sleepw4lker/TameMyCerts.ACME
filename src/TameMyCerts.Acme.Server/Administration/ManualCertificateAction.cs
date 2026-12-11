using TameMyCerts.Acme.Domain.Administration;

namespace TameMyCerts.Acme.Server.Administration;

/// <summary>A certificate a Certification Authority holds that an administrator must revoke or find by hand.</summary>
/// <param name="CertificationAuthority">The Certification Authority's <c>cn</c>.</param>
/// <param name="SerialNumber">The certificate's serial number, or null when it is not known.</param>
/// <param name="RequestId">The Certification Authority's request identifier, or null when it is not known.</param>
/// <param name="OrderId">The Order the certificate was issued for, or might have been.</param>
/// <param name="Cause">Why the certificate needs the administrator.</param>
/// <param name="RevocationOutcome">
/// What became of the ACME Server's own attempt to revoke it, in the words of Audit Event 2001's
/// <c>RevocationOutcome</c>; null when none was made, because there was nothing to revoke by.
/// </param>
/// <param name="ConfigurationString">The Certification Authority's configuration string, or null when it is not known.</param>
public sealed record ManualCertificateAction(
    string CertificationAuthority,
    string? SerialNumber,
    int? RequestId,
    string OrderId,
    ManualCertificateActionCause Cause,
    string? RevocationOutcome,
    string? ConfigurationString)
{
    /// <summary>
    /// What an administrator runs on a host with the AD CS tools: the revocation itself when the
    /// serial number and the Certification Authority's address are known, the lookup of the serial
    /// number when only the request is, and otherwise nothing, the event then saying where to look.
    /// </summary>
    public string Command => (ConfigurationString, SerialNumber, RequestId) switch
    {
        (string configuration, string serialNumber, _) => $"certutil -config \"{configuration}\" -revoke {serialNumber} 0",
        (string configuration, null, int requestId) =>
            $"certutil -config \"{configuration}\" -view -restrict \"RequestId={requestId}\" -out \"SerialNumber\", then certutil -config \"{configuration}\" -revoke <serial number> 0",
        _ => AdminFieldValues.NotApplicable,
    };
}
