using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain.Renewal;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The RenewalInfo object of RFC 9773 §4.2: the Renewal Window, as a client sees it. No
/// <c>explanationURL</c> is offered, since there is no page to point at.
/// </summary>
public sealed record AcmeRenewalInformationDocument
{
    /// <summary>The Renewal Window.</summary>
    [JsonPropertyName("suggestedWindow")]
    [JsonPropertyOrder(1)]
    public required AcmeRenewalWindowDocument SuggestedWindow { get; init; }

    /// <summary>The Renewal Window as a client is shown it.</summary>
    public static AcmeRenewalInformationDocument For(RenewalWindow window) => new()
    {
        SuggestedWindow = new AcmeRenewalWindowDocument
        {
            Start = AcmeTimestamp.Format(window.StartUtc),
            End = AcmeTimestamp.Format(window.EndUtc),
        },
    };
}

/// <summary>The window itself. RFC 9773 §4.2 forbids an end that does not follow the start.</summary>
public sealed record AcmeRenewalWindowDocument
{
    /// <summary>When the Renewal Window opens.</summary>
    [JsonPropertyName("start")]
    [JsonPropertyOrder(1)]
    public required string Start { get; init; }

    /// <summary>When the Renewal Window closes.</summary>
    [JsonPropertyName("end")]
    [JsonPropertyOrder(2)]
    public required string End { get; init; }
}
