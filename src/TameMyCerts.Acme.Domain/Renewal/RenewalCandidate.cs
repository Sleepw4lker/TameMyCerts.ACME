using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Renewal;

/// <summary>
/// What the daily evaluation of certificates not renewed reads of one Issuance Record whose
/// Renewal Window has opened and that has not been settled yet (ADR 0009).
/// </summary>
/// <param name="Id">The Issuance Record's identifier.</param>
/// <param name="AccountId">The Account that ordered the certificate.</param>
/// <param name="Identifiers">The certificate's Identifiers, as <c>Identifier.Join</c> wrote them.</param>
/// <param name="CertificationAuthority">The <c>cn</c> of the Certification Authority that issued it.</param>
/// <param name="SerialNumber">The certificate's serial number, uppercase hex.</param>
/// <param name="IssuedAtUtc">When it was issued.</param>
/// <param name="NotAfterUtc">When it expires.</param>
/// <param name="RenewalWindowOpensAtUtc">Where its Renewal Window opens, as recorded at issuance.</param>
/// <param name="RevocationReason">Why it was revoked through this ACME Server; null while it has not been.</param>
/// <param name="Notice">How far the Admin Events about it have gone.</param>
/// <param name="SameSetSuccessor">
/// The serial number of the latest certificate issued after it for exactly its Identifier set and
/// not revoked, whichever Account ordered it and whether or not it named this one as replaced;
/// null when there is none.
/// </param>
public sealed record RenewalCandidate(
    string Id,
    string AccountId,
    string Identifiers,
    string CertificationAuthority,
    string SerialNumber,
    DateTime IssuedAtUtc,
    DateTime NotAfterUtc,
    DateTime RenewalWindowOpensAtUtc,
    RevocationReason? RevocationReason,
    RenewalNotice Notice,
    string? SameSetSuccessor);
