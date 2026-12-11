using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// The <c>TmcAcme*</c> request attributes of a submission: what the ACME Server knows about the
/// enrolling client, recorded at the Certification Authority (ADR 0087). A record, never a basis
/// for a decision.
/// </summary>
public static class SubmissionAttributes
{
    /// <summary>What a name is recorded with when no valid Challenge of its Authorization is on record.</summary>
    public const string UnknownChallengeType = "unknown";

    /// <summary>
    /// The attributes, in a fixed order. The two that identify the client are left out when
    /// <paramref name="recordClient"/> is false; the Predecessor Certificate's only when
    /// <paramref name="predecessorSerialNumber"/> is null.
    /// </summary>
    /// <param name="recordClient">Whether the source address and User-Agent are recorded (<see cref="IssuanceOptions.RecordClientInRequest"/>).</param>
    /// <param name="sourceAddress">The finalize request's source address.</param>
    /// <param name="userAgent">The finalize request's User-Agent.</param>
    /// <param name="accountUrl">The Account URL.</param>
    /// <param name="orderUrl">The Order URL.</param>
    /// <param name="correlationId">The correlation ID Audit Event 2000 carries.</param>
    /// <param name="validationTypes">The distinct Challenge types that proved the Order's names (<see cref="DescribeTypes"/>).</param>
    /// <param name="predecessorSerialNumber">The serial number of the Predecessor Certificate the Order named, if any.</param>
    /// <param name="serverVersion">The ACME Server's version.</param>
    public static IReadOnlyList<RequestAttributeEntry> Build(
        bool recordClient,
        string sourceAddress,
        string userAgent,
        string accountUrl,
        string orderUrl,
        string correlationId,
        string validationTypes,
        string? predecessorSerialNumber,
        string serverVersion)
    {
        List<RequestAttributeEntry> attributes = [];

        if (recordClient)
        {
            attributes.Add(RequestAttributeEntry.Of(RequestAttributeNames.ClientIp, sourceAddress));
            attributes.Add(RequestAttributeEntry.Of(RequestAttributeNames.ClientUserAgent, userAgent));
        }

        attributes.Add(RequestAttributeEntry.Of(RequestAttributeNames.Account, accountUrl));
        attributes.Add(RequestAttributeEntry.Of(RequestAttributeNames.Order, orderUrl));
        attributes.Add(RequestAttributeEntry.Of(RequestAttributeNames.CorrelationId, correlationId));
        attributes.Add(RequestAttributeEntry.Of(RequestAttributeNames.Validations, validationTypes));

        if (predecessorSerialNumber is not null)
        {
            attributes.Add(RequestAttributeEntry.Of(RequestAttributeNames.Replaces, predecessorSerialNumber));
        }

        attributes.Add(RequestAttributeEntry.Of(RequestAttributeNames.ServerVersion, serverVersion));

        return attributes;
    }

    /// <summary>
    /// Per name, the type of the Challenge that proved it, as positions in the Order's Identifiers
    /// grouped by type (<see cref="Identifier.JoinPositions"/>): <c>dns-01=1-2 http-01=3</c>. A
    /// reused Authorization counts like any other; a name with no valid Challenge on record is
    /// <see cref="UnknownChallengeType"/>.
    /// </summary>
    /// <param name="order">The Order, with its Authorizations.</param>
    /// <param name="validatedChallengeTypes">The type of the valid Challenge, by the identifier of its Authorization.</param>
    public static string DescribeValidation(Order order, IReadOnlyDictionary<string, string> validatedChallengeTypes) =>
        Identifier.JoinPositions(order.Authorizations.Select(authorization =>
            (authorization.Identifier, validatedChallengeTypes.GetValueOrDefault(authorization.Id, UnknownChallengeType))));

    /// <summary>
    /// The Challenge types that proved the Order's names, each once, sorted ordinally and
    /// comma-separated: <c>dns-01,http-01</c>. No names: those are in the certificate, and Audit
    /// Event 2000's <c>Validation</c> field gives the type per name; the correlation ID leads to it.
    /// </summary>
    /// <param name="order">The Order, with its Authorizations.</param>
    /// <param name="validatedChallengeTypes">The type of the valid Challenge, by the identifier of its Authorization.</param>
    public static string DescribeTypes(Order order, IReadOnlyDictionary<string, string> validatedChallengeTypes) =>
        string.Join(
            ',',
            order.AuthorizationsInOrder
                .Select(authorization => validatedChallengeTypes.GetValueOrDefault(authorization.Id, UnknownChallengeType))
                .Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal));
}
