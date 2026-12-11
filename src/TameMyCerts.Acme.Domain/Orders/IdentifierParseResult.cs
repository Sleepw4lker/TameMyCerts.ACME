using System.Diagnostics.CodeAnalysis;

namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>
/// The outcome of reading an identifier object: either an <see cref="Identifier"/>, or the problem
/// type and detail that refuse it.
/// </summary>
public sealed record IdentifierParseResult
{
    private IdentifierParseResult(Identifier? identifier, string? problemType, string? detail)
    {
        Identifier = identifier;
        ProblemType = problemType;
        Detail = detail;
    }

    /// <summary>The Identifier as read. Null when it was refused.</summary>
    public Identifier? Identifier { get; }

    /// <summary>The problem type that refuses the identifier object. Null when it was read.</summary>
    public string? ProblemType { get; }

    /// <summary>The problem document's detail: what is wrong with the value, worded for the client's user.</summary>
    public string? Detail { get; }

    /// <summary>Whether the Identifier was read, in which case <see cref="Identifier"/> is set; otherwise <see cref="ProblemType"/> and <see cref="Detail"/> are.</summary>
    [MemberNotNullWhen(true, nameof(Identifier))]
    [MemberNotNullWhen(false, nameof(ProblemType))]
    [MemberNotNullWhen(false, nameof(Detail))]
    public bool IsValid => Identifier is not null;

    /// <summary>An identifier object that is an acceptable Identifier.</summary>
    public static IdentifierParseResult Valid(Identifier identifier) => new(identifier, null, null);

    /// <summary>An identifier of a type the ACME Server does not issue for: <c>unsupportedIdentifier</c>.</summary>
    public static IdentifierParseResult Unsupported(string detail) =>
        new(null, AcmeProblemTypes.UnsupportedIdentifier, detail);

    /// <summary>An identifier object that names no value at all: <c>malformed</c>.</summary>
    public static IdentifierParseResult Malformed(string detail) =>
        new(null, AcmeProblemTypes.Malformed, detail);

    /// <summary>An identifier of a supported type whose value is not acceptable: <c>rejectedIdentifier</c>.</summary>
    public static IdentifierParseResult Rejected(string detail) =>
        new(null, AcmeProblemTypes.RejectedIdentifier, detail);
}
