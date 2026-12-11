using System.Globalization;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// The CRL reason codes of RFC 5280 §5.3.1, by number. RFC 8555 §7.6 carries the same numbers on
/// the wire, and ADCS takes the ones it accepts as they are.
/// </summary>
public enum RevocationReason
{
    /// <summary>No reason given.</summary>
    Unspecified = 0,

    /// <summary>The certificate's private key is known or suspected to be compromised.</summary>
    KeyCompromise = 1,

    /// <summary>The issuing Certification Authority's key is known or suspected to be compromised.</summary>
    CaCompromise = 2,

    /// <summary>The subject's name or affiliation has changed.</summary>
    AffiliationChanged = 3,

    /// <summary>The certificate has been replaced.</summary>
    Superseded = 4,

    /// <summary>The certificate is no longer needed for the purpose it was issued for.</summary>
    CessationOfOperation = 5,

    /// <summary>
    /// The certificate is suspended rather than revoked for good; ADCS can lift the hold later. Never
    /// accepted from a client: a hold is placed and lifted at the Certification Authority (ADR 0015).
    /// </summary>
    CertificateHold = 6,

    /// <summary>Lifts a hold. Not a revocation, and never accepted from a client.</summary>
    RemoveFromCrl = 8,

    /// <summary>The subject's privileges have been withdrawn. ADCS does not accept it.</summary>
    PrivilegeWithdrawn = 9,

    /// <summary>An attribute authority is compromised. ADCS does not accept it.</summary>
    AaCompromise = 10,
}

/// <summary>
/// Which reason codes a revocation through this ACME Server may carry: the ones ADCS accepts, but for
/// <c>cACompromise</c> and <c>certificateHold</c>.
/// </summary>
/// <remarks>
/// <c>ICertAdmin2::RevokeCertificate</c> takes reasons 0 through 6 and answers
/// <c>E_INVALIDARG</c> to <c>privilegeWithdrawn</c> (9) and <c>aaCompromise</c> (10), which RFC
/// 8555 would otherwise allow (ADR 0015). <c>cACompromise</c> (2) claims that the issuing
/// Certification Authority's key is compromised, which no subscriber holding an end-entity
/// certificate can credibly say, and the CRL would carry the claim to every relying party; the
/// CA/Browser Forum and Mozilla do not allow it for end-entity certificates, and Boulder refuses it.
/// AD CS offers it to its administrators, which is where it belongs. <c>certificateHold</c> (6) is
/// the one revocation ADCS can reverse, and the Issuance Record's mark cannot follow it back: a
/// revocation through ACME is one-way, and a hold stays something done at the Certification
/// Authority (ADR 0015). <c>removeFromCRL</c> (8) is not a revocation at all but the lifting of a
/// hold, which ADCS performs through a value of its own and which an ACME revocation must never do.
/// Code 7 is unused. None of these is substituted with another reason; a client asking for one is
/// told to pick another (<c>badRevocationReason</c>). <c>affiliationChanged</c> (3) stays: AD CS
/// offers it, and it is a real reason in an enterprise.
/// </remarks>
public static class RevocationReasons
{
    /// <summary>The accepted codes, for the problem document that lists them.</summary>
    public static IReadOnlyList<int> Accepted { get; } = [0, 1, 3, 4, 5];

    /// <summary>
    /// A reason code as a problem document names it: the number followed by its RFC 5280 §5.3.1 name,
    /// such as <c>2 (cACompromise)</c>, or the number alone for a code RFC 5280 does not name.
    /// </summary>
    public static string Describe(int code) => code switch
    {
        0 => "0 (unspecified)",
        1 => "1 (keyCompromise)",
        2 => "2 (cACompromise)",
        3 => "3 (affiliationChanged)",
        4 => "4 (superseded)",
        5 => "5 (cessationOfOperation)",
        6 => "6 (certificateHold)",
        8 => "8 (removeFromCRL)",
        9 => "9 (privilegeWithdrawn)",
        10 => "10 (aACompromise)",
        _ => code.ToString(CultureInfo.InvariantCulture),
    };

    /// <summary>Reads a reason code from a revocation request as a <see cref="RevocationReason"/>, if it is one of <see cref="Accepted"/>.</summary>
    /// <returns>Whether the code is one of <see cref="Accepted"/>; a client sending another is answered <c>badRevocationReason</c>.</returns>
    public static bool TryAccept(int code, out RevocationReason reason)
    {
        reason = (RevocationReason)code;

        return Accepted.Contains(code);
    }
}
