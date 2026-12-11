namespace TameMyCerts.Acme.Server.Administration;

/// <summary>Why a certificate must be revoked or found by hand: the <c>Cause</c> of Admin Event 6016.</summary>
public enum ManualCertificateActionCause
{
    /// <summary>The certificate does not match its Order, and the ACME Server could not revoke it (Audit Event 2001).</summary>
    CertificateDoesNotMatchOrder,

    /// <summary>The certificate was issued after its Order had been failed as lost, and the ACME Server could not revoke it (Audit Event 2003).</summary>
    IssuedAfterOrderFailed,

    /// <summary>The certificate's Issuance Record could not be saved, and the ACME Server could not revoke it (Audit Event 2003).</summary>
    IssuanceRecordNotSaved,

    /// <summary>The certificate the Certification Authority returned could not be read; it exists there by its request identifier.</summary>
    CertificateUnreadable,

    /// <summary>A submission never completed; a certificate may exist at the Certification Authority with no Issuance Record (Audit Event 2003).</summary>
    SubmissionOrphaned,
}
