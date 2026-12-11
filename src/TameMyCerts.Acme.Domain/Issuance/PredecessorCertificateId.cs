namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// The Predecessor Certificate an Order's Replacement Claim names, by the coordinates its Issuance
/// Record is found by: the key identifier of its issuer and its serial number, both uppercase hex.
/// </summary>
/// <param name="IssuerKeyIdentifier">The key identifier of the issuer, uppercase hex.</param>
/// <param name="SerialNumber">The serial number's content octets, uppercase hex.</param>
public sealed record PredecessorCertificateId(string IssuerKeyIdentifier, string SerialNumber);
