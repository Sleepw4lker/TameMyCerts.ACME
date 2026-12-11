namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Turns the status behind a Certification Authority's refusal into a sentence naming what to fix,
/// when the refusal is about the signature on the submission (ADR 0042).
/// </summary>
/// <remarks>
/// <para>
/// The CA's own disposition message comes back in the CA's locale and is passed through as it is.
/// These statuses do not: an <c>HRESULT</c> is the same number everywhere, and each of these means
/// exactly one misconfiguration, so each is worth a sentence an administrator can act on.
/// </para>
/// <para>
/// Three statuses are recognised exactly, because the protocol defines them. Everything in the
/// certificate facility is treated as one case instead of enumerated: which of those codes a CA
/// can actually produce while verifying a signer is not documented, and guessing at the list would
/// put wrong advice next to a real failure. "Time-valid and trusted" covers every member of it.
/// </para>
/// </remarks>
public static class RequestAgentSignatureRefusal
{
    /// <summary><c>CERTSRV_E_SIGNATURE_POLICY_REQUIRED</c>: the template demands a signature and the submission carried none.</summary>
    private const int SignaturePolicyRequired = unchecked((int)0x80094809);

    /// <summary><c>CERTSRV_E_SIGNATURE_COUNT</c>: fewer signatures than the template demands.</summary>
    private const int SignatureCount = unchecked((int)0x8009480A);

    /// <summary><c>CERTSRV_E_SIGNATURE_REJECTED</c>: the signer did not carry the policies the template demands of one.</summary>
    private const int SignatureRejected = unchecked((int)0x8009480B);

    /// <summary><c>FACILITY_CERT</c>: the facility every certificate chain and trust failure is reported in.</summary>
    private const int CertificateFacility = unchecked((int)0x800B0000);

    private const int FacilityMask = unchecked((int)0xFFFF0000);

    /// <summary>
    /// A sentence for the Diagnostic Log, in the terms of Active Directory Certificate Services, or an empty
    /// string when the status is not about the signature. It never reaches the client (ADR 0086).
    /// </summary>
    /// <param name="lastStatus">The status the Certification Authority reported, as an <c>HRESULT</c>.</param>
    public static string Explain(int lastStatus) => lastStatus switch
    {
        SignaturePolicyRequired =>
            " The Certification Authority requires an authorized signature for this Certificate Template, and " +
            "this submission carried none. Either the ACME Server lags the Certification Authority: it had not " +
            "yet read that requirement, or holds no Request Agent Certificate able to meet it, and it reads the " +
            "template again at the next discovery refresh. Or the Certification Authority lags the directory: " +
            "the requirement was removed from the template, and the Certification Authority still enforces its " +
            "older copy until it refreshes its template cache (certutil -pulse on it, or a restart of its " +
            "certificate service).",

        SignatureCount =>
            " The Certificate Template requires more than one authorized signature. A submission from this " +
            "ACME Server carries one, so this template cannot be served until the number required is one.",

        SignatureRejected =>
            " The Request Agent Certificate that signed does not carry the policies the Certificate Template " +
            "requires of a signature. Check the policy required in the signature on the template's issuance " +
            "requirements against the certificate's application and issuance policies.",

        _ => (lastStatus & FacilityMask) == CertificateFacility
            ? " The Certification Authority could not verify the Request Agent Certificate that signed. Check " +
                "that it is within its validity period and that the Certification Authority trusts its chain."
            : string.Empty,
    };
}
