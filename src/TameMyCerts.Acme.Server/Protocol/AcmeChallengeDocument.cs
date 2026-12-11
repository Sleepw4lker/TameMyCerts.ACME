using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The challenge object of RFC 8555 §8, as a client sees it.
/// </summary>
/// <remarks>
/// <para>
/// Flat: no validation records, and no error member until there is an error to report. At least
/// one client's challenge matcher cannot survive a nested object, so the one nested object the
/// RFC requires — the error of an invalid Challenge — is the last member, where a shallow match
/// on the object still finds the type, URL and token before it.
/// </para>
/// <para>
/// A Challenge being retried is processing and carries no error; the error attaches only on
/// reaching the terminal state.
/// </para>
/// </remarks>
public sealed record AcmeChallengeDocument
{
    /// <summary>The challenge type, such as <c>http-01</c>.</summary>
    [JsonPropertyName("type")]
    [JsonPropertyOrder(1)]
    public required string Type { get; init; }

    /// <summary>The Challenge's URL, which a client posts to when it is ready to be validated.</summary>
    [JsonPropertyName("url")]
    [JsonPropertyOrder(2)]
    public required string Url { get; init; }

    /// <summary>The Challenge's status.</summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(3)]
    public required string Status { get; init; }

    /// <summary>The token the client builds its key authorization from. Absent for dns-persist-01, which has none (draft-ietf-acme-dns-persist-03 §3.1).</summary>
    [JsonPropertyName("token")]
    [JsonPropertyOrder(4)]
    public string? Token { get; init; }

    /// <summary>
    /// The issuer domain names a dns-persist-01 record may name, the ones the directory lists
    /// (draft-ietf-acme-dns-persist-03 §3.1). Absent for every other type.
    /// </summary>
    [JsonPropertyName("issuerDomainNames")]
    [JsonPropertyOrder(5)]
    public IReadOnlyList<string>? IssuerDomainNames { get; init; }

    /// <summary>When the Challenge was validated, absent until it has been.</summary>
    [JsonPropertyName("validated")]
    [JsonPropertyOrder(6)]
    public string? Validated { get; init; }

    /// <summary>Why the Challenge failed, absent until it has reached the terminal invalid state.</summary>
    [JsonPropertyName("error")]
    [JsonPropertyOrder(7)]
    public AcmeChallengeErrorDocument? Error { get; init; }

    /// <summary>The Challenge as a client is shown it.</summary>
    public static AcmeChallengeDocument For(Challenge challenge, AcmeUrls urls, DnsPersistIssuers issuers) => new()
    {
        Type = challenge.Type,
        Url = urls.Challenge(challenge.Id),
        Status = challenge.Status.ToWireName(),
        Token = IsPersistent(challenge) ? null : challenge.Token,
        IssuerDomainNames = IsPersistent(challenge) ? issuers.Names : null,
        Validated = challenge.ValidatedAtUtc is DateTime validatedAt ? AcmeTimestamp.Format(validatedAt) : null,
        Error = challenge.Error is ChallengeError error ? new AcmeChallengeErrorDocument(error.Type, error.Detail) : null,
    };

    private static bool IsPersistent(Challenge challenge) =>
        string.Equals(challenge.Type, DnsPersist01ChallengeValidator.ChallengeType, StringComparison.Ordinal);
}

/// <summary>The problem document an invalid Challenge carries: what went wrong, for the server owner.</summary>
public sealed record AcmeChallengeErrorDocument(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("detail")] string Detail);
