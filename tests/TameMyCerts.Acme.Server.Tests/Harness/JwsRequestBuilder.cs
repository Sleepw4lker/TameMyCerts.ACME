using System.Buffers.Text;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// Builds the flattened JWS a client POSTs, with every part open to tampering so that a test can
/// send exactly the malformed request it is about.
/// </summary>
public sealed class JwsRequestBuilder(AcmeSigningKey key)
{
    public const string JoseContentType = "application/jose+json";

    /// <summary>Omitted from the header when null.</summary>
    public string? Nonce { get; set; }

    /// <summary>Omitted from the header when null.</summary>
    public string? Url { get; set; }

    /// <summary>Omitted from the header when null.</summary>
    public string? Algorithm { get; set; } = key.Algorithm;

    /// <summary>Embedded in the header when set.</summary>
    public string? JwkJson { get; set; }

    /// <summary>Put in the header when set.</summary>
    public string? Kid { get; set; }

    /// <summary>Put in the header as the raw JSON value of <c>crit</c> when set.</summary>
    public string? CritJson { get; set; }

    /// <summary>
    /// The protected header, byte for byte, in place of the one built from the members above:
    /// for headers <see cref="JsonObject"/> cannot write, such as one that repeats a member. It is
    /// signed as it is.
    /// </summary>
    public string? ProtectedHeaderJson { get; set; }

    public string Payload { get; set; } = string.Empty;

    /// <summary>The request's Content-Type; null sends none.</summary>
    public string? ContentType { get; set; } = JoseContentType;

    /// <summary>Replaces the signature the key would produce.</summary>
    public Func<byte[], byte[]>? SignWith { get; set; }

    public Action<JsonObject>? EditEnvelope { get; set; }

    /// <summary>Replaces the whole body.</summary>
    public string? RawBody { get; set; }

    public HttpContent Build()
    {
        ByteArrayContent content = new(Encoding.UTF8.GetBytes(RawBody ?? BuildJson()));
        content.Headers.ContentType = ContentType is null ? null : MediaTypeHeaderValue.Parse(ContentType);

        return content;
    }

    /// <summary>
    /// The flattened JWS as JSON, which is also what the inner JWS of a key rollover is: a JWS
    /// carried as the payload of another (RFC 8555 §7.3.5).
    /// </summary>
    public string BuildJson()
    {
        JsonObject header = [];

        if (Algorithm is not null)
        {
            header["alg"] = Algorithm;
        }

        if (Nonce is not null)
        {
            header["nonce"] = Nonce;
        }

        if (Url is not null)
        {
            header["url"] = Url;
        }

        if (JwkJson is not null)
        {
            header["jwk"] = JsonNode.Parse(JwkJson);
        }

        if (Kid is not null)
        {
            header["kid"] = Kid;
        }

        if (CritJson is not null)
        {
            header["crit"] = JsonNode.Parse(CritJson);
        }

        string protectedPart = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(ProtectedHeaderJson ?? header.ToJsonString()));
        string payloadPart = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Payload));
        byte[] signingInput = Encoding.ASCII.GetBytes(protectedPart + "." + payloadPart);
        byte[] signature = (SignWith ?? key.Sign)(signingInput);

        JsonObject envelope = new()
        {
            ["protected"] = protectedPart,
            ["payload"] = payloadPart,
            ["signature"] = Base64Url.EncodeToString(signature),
        };

        EditEnvelope?.Invoke(envelope);

        return envelope.ToJsonString();
    }
}
