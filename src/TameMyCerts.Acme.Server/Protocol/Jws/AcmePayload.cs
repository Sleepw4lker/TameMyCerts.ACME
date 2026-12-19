using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace TameMyCerts.Acme.Server.Protocol.Jws;

/// <summary>Reads the JSON object a verified request carries as its payload.</summary>
public static class AcmePayload
{
    /// <summary>
    /// An empty payload reads as a request with no members set, for the callers that accept one.
    /// RFC 8555 §6.3 reserves the empty payload for POST-as-GET, so a resource that does not serve
    /// POST-as-GET must refuse it before reading: newAccount does.
    /// </summary>
    public static bool TryRead<TRequest>(
        string payload,
        [NotNullWhen(true)] out TRequest? request,
        [NotNullWhen(false)] out AcmeProblem? problem)
        where TRequest : class, new()
    {
        if (payload.Length is 0)
        {
            request = new TRequest();
            problem = null;

            return true;
        }

        try
        {
            request = JsonSerializer.Deserialize<TRequest>(payload, AcmeJson.Options);
        }
        // Stryker disable once Block: the mutated method sets its out parameters to null first, and the deserializer threw before it assigned the request, so the request is null with the block or without it
        catch (JsonException)
        {
            request = null;
        }

        if (request is null)
        {
            problem = AcmeProblem.Malformed("The request payload is not the JSON object this resource takes.");

            return false;
        }

        problem = null;

        return true;
    }
}
