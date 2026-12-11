namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// What the ACME Server records about the enrolling client in the request it submits to the
/// Certification Authority (ADR 0087).
/// </summary>
public sealed class IssuanceOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Acme:Issuance";

    /// <summary>
    /// Whether the client's source address and User-Agent go to the Certification Authority as the
    /// <c>TmcAcmeClientIp</c> and <c>TmcAcmeClientUserAgent</c> request attributes. They are
    /// personal data that the Certification Authority's database keeps and this ACME Server cannot
    /// delete. Off by default: Audit Event 2000 carries both, and the <c>TmcAcmeCorrelationId</c>
    /// attribute leads there. On adds exactly those two; every other attribute is always sent.
    /// </summary>
    public bool RecordClientInRequest { get; set; }
}
