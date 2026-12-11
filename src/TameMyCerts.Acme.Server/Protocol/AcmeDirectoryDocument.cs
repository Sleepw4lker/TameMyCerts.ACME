using System.Text.Json.Serialization;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The directory resource: the one entry point an ACME client fetches first, and the only URL it
/// is expected to hold in its configuration (RFC 8555 §7.1.1, ADR 0050).
/// </summary>
/// <remarks>
/// <para>
/// <c>meta</c> carries the Profiles the directory offers (draft-ietf-acme-profiles), and always
/// at least one: a directory with none to offer is not served at all (ADR 0055), so no client
/// sees a <c>meta</c> with null members, which has broken certbot in the wild. It carries the
/// deployment's Terms of Service URL when there is one, and nothing when there is none.
/// <c>externalAccountRequired</c> is never set. <c>newAuthz</c> is absent
/// because pre-authorization is not implemented — advertising it would invite a request that
/// cannot be served. <c>renewalInfo</c> is carried at the top level.
/// </para>
/// </remarks>
public sealed record AcmeDirectoryDocument
{
    /// <summary>The newNonce URL.</summary>
    [JsonPropertyName("newNonce")]
    [JsonPropertyOrder(1)]
    public required string NewNonce { get; init; }

    /// <summary>The newAccount URL.</summary>
    [JsonPropertyName("newAccount")]
    [JsonPropertyOrder(2)]
    public required string NewAccount { get; init; }

    /// <summary>The newOrder URL.</summary>
    [JsonPropertyName("newOrder")]
    [JsonPropertyOrder(3)]
    public required string NewOrder { get; init; }

    /// <summary>The revokeCert URL.</summary>
    [JsonPropertyName("revokeCert")]
    [JsonPropertyOrder(4)]
    public required string RevokeCert { get; init; }

    /// <summary>The keyChange URL.</summary>
    [JsonPropertyName("keyChange")]
    [JsonPropertyOrder(5)]
    public required string KeyChange { get; init; }

    /// <summary>The renewal information URL (RFC 9773).</summary>
    [JsonPropertyName("renewalInfo")]
    [JsonPropertyOrder(6)]
    public required string RenewalInfo { get; init; }

    /// <summary>
    /// The directory's metadata: the Terms of Service when the deployment has them, and the
    /// Profiles offered, of which there is always at least one.
    /// </summary>
    [JsonPropertyName("meta")]
    [JsonPropertyOrder(7)]
    public required AcmeDirectoryMetaDocument Meta { get; init; }
}

/// <summary>The <c>meta</c> object of the directory: what a client may learn before it registers.</summary>
public sealed record AcmeDirectoryMetaDocument
{
    /// <summary>
    /// The URL of the Terms of Service a client must agree to when it registers (RFC 8555 §7.3),
    /// absent when the deployment has none. First, as Boulder writes it.
    /// </summary>
    [JsonPropertyName("termsOfService")]
    [JsonPropertyOrder(1)]
    public string? TermsOfService { get; init; }

    /// <summary>
    /// The Profiles a client may name in newOrder, by name, each with the URL of the page that
    /// describes it to the client's user (draft-ietf-acme-profiles-02). The name is the Certificate
    /// Template's <c>cn</c>.
    /// </summary>
    [JsonPropertyName("profiles")]
    [JsonPropertyOrder(2)]
    public required IReadOnlyDictionary<string, string> Profiles { get; init; }

    /// <summary>
    /// The issuer domain names a dns-persist-01 record may name (draft-ietf-acme-dns-persist-03
    /// §3.2); present only while that challenge is offered.
    /// </summary>
    [JsonPropertyName("issuerDomainNames")]
    [JsonPropertyOrder(3)]
    public IReadOnlyList<string>? IssuerDomainNames { get; init; }

    /// <summary>The prefix of the hashed Account URI a dns-persist-01 record carries; present only while that challenge is offered.</summary>
    [JsonPropertyName("accountHashPrefix")]
    [JsonPropertyOrder(4)]
    public string? AccountHashPrefix { get; init; }
}
