using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The order object of RFC 8555 §7.1.3, as a client sees it.
/// </summary>
/// <remarks>
/// Every entry in <c>authorizations</c> is a non-empty absolute URL. At least one client does no
/// defensive filtering of the array and fails hard on anything else. The certificate member is
/// present once there is a certificate, the error member once finalization has failed, the
/// replaces member when the Order named a Predecessor Certificate, the profile member once a
/// Certificate Template is chosen (draft-ietf-acme-profiles), and none is ever emitted empty.
/// </remarks>
public sealed record AcmeOrderDocument
{
    /// <summary>The Order's status as of now.</summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    public required string Status { get; init; }

    /// <summary>When the Order is invalid from, unless finalization has taken over by then.</summary>
    [JsonPropertyName("expires")]
    [JsonPropertyOrder(2)]
    public required string Expires { get; init; }

    /// <summary>The Identifiers the Order is for.</summary>
    [JsonPropertyName("identifiers")]
    [JsonPropertyOrder(3)]
    public required IReadOnlyList<AcmeIdentifierDocument> Identifiers { get; init; }

    /// <summary>The URLs of the Order's Authorizations, in the same order as <see cref="Identifiers"/>.</summary>
    [JsonPropertyName("authorizations")]
    [JsonPropertyOrder(4)]
    public required IReadOnlyList<string> Authorizations { get; init; }

    /// <summary>The URL the client posts its CSR to.</summary>
    [JsonPropertyName("finalize")]
    [JsonPropertyOrder(5)]
    public required string Finalize { get; init; }

    /// <summary>The URL of the certificate, present once there is one.</summary>
    [JsonPropertyName("certificate")]
    [JsonPropertyOrder(6)]
    public string? Certificate { get; init; }

    /// <summary>Why the Order failed, present once it has.</summary>
    [JsonPropertyName("error")]
    [JsonPropertyOrder(7)]
    public AcmeOrderErrorDocument? Error { get; init; }

    /// <summary>
    /// The Predecessor Certificate this Order replaces, present when the Order named one. RFC 9773
    /// §5 requires it be reflected here and on every later read of the Order, unchanged.
    /// </summary>
    [JsonPropertyName("replaces")]
    [JsonPropertyOrder(8)]
    public string? Replaces { get; init; }

    /// <summary>
    /// The Profile the certificate is issued under: the Certificate Template the Order named, or
    /// the one its CSR was matched to at finalization. Absent until one is chosen, which
    /// draft-ietf-acme-profiles would rather have happen at newOrder; here the key arrives with
    /// the CSR, so it cannot (ADR 0050).
    /// </summary>
    [JsonPropertyName("profile")]
    [JsonPropertyOrder(9)]
    public string? Profile { get; init; }

    /// <summary>The Order as a client is shown it at <paramref name="now"/>.</summary>
    public static AcmeOrderDocument For(Order order, DateTime now, AcmeUrls urls)
    {
        Authorization[] authorizations = [.. order.AuthorizationsInOrder];

        return new AcmeOrderDocument
        {
            Status = order.StatusAt(now).ToWireName(),
            Expires = AcmeTimestamp.Format(order.ExpiresAt()),
            Identifiers = [.. authorizations.Select(authorization => AcmeIdentifierDocument.For(authorization.Identifier))],
            Authorizations = [.. authorizations.Select(authorization => urls.Authorization(authorization.Id))],
            Finalize = urls.Finalize(order.Id),
            Certificate = order.CertificateId is string certificateId ? urls.Certificate(certificateId) : null,
            Error = order.Error is OrderError error ? new AcmeOrderErrorDocument(error.Type, error.Detail) : null,
            Replaces = order.Replaces,
            Profile = order.CertificateTemplateName,
        };
    }
}

/// <summary>The problem document a failed Order carries: what went wrong, in the Certification Authority's words where it had any.</summary>
public sealed record AcmeOrderErrorDocument(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("detail")] string Detail);
