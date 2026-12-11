namespace TameMyCerts.Acme.CertificationAuthority;

/// <summary>
/// The disposition codes <c>ICertRequest::Submit</c> returns (<c>CR_DISP_*</c>). The call itself
/// succeeds on a denial; this is where the verdict is.
/// </summary>
internal enum RequestDisposition
{
    /// <summary><c>CR_DISP_INCOMPLETE</c>: the CA did not finish processing the request.</summary>
    Incomplete = 0,

    /// <summary><c>CR_DISP_ERROR</c>: the request failed at the CA; the last status says why.</summary>
    Error = 1,

    /// <summary><c>CR_DISP_DENIED</c>: the CA, its policy module or a certificate manager refused the request.</summary>
    Denied = 2,

    /// <summary><c>CR_DISP_ISSUED</c>: the certificate was issued and can be read from the CA.</summary>
    Issued = 3,

    /// <summary><c>CR_DISP_ISSUED_OUT_OF_BAND</c>: issued, but delivered by some other route than this response.</summary>
    IssuedOutOfBand = 4,

    /// <summary>ADCS's own name (<c>CR_DISP_UNDER_SUBMISSION</c>) for what the glossary calls a Pending Request.</summary>
    UnderSubmission = 5,

    /// <summary><c>CR_DISP_REVOKED</c>: the certificate was issued and has since been revoked.</summary>
    Revoked = 6,
}
