using System.Diagnostics.CodeAnalysis;
using System.Net;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Validation;

/// <summary>The result of one Validation attempt: control demonstrated, or why not.</summary>
public sealed record ChallengeValidationOutcome
{
    private ChallengeValidationOutcome(ChallengeError? error, Exception? cause = null)
    {
        Error = error;
        Cause = cause;
    }

    /// <summary>Why control was not demonstrated; null when it was.</summary>
    public ChallengeError? Error { get; }

    /// <summary>
    /// What was thrown on the way to <see cref="Error"/>, if anything. It goes to the Diagnostic Log
    /// and never into the error's detail, which uses fixed wording and names only what the client
    /// sent or controls (ADR 0086).
    /// </summary>
    public Exception? Cause { get; }

    /// <summary>Whether this attempt demonstrated control of the Identifier.</summary>
    [MemberNotNullWhen(false, nameof(Error))]
    public bool Succeeded => Error is null;

    /// <summary>
    /// When the proof stops being good, if sooner than a proof normally lasts: a standing record
    /// ends at its <c>persistUntil</c>. Null for a proof that carries no end of its own.
    /// </summary>
    public DateTime? ValidUntilUtc { get; private init; }

    /// <summary>
    /// Whether the attempt failed because the address policy refused every address the Validation
    /// Target had (ADR 0044, ADR 0045): a failure whose remedy is the policy or the client's DNS,
    /// which the Admin Event for a client that keeps failing says (ADR 0009).
    /// </summary>
    public bool TargetRefused { get; private init; }

    /// <summary>
    /// How the attempt ended, by the layer it reached; never part of <see cref="Error"/>, whose
    /// wording it does not change. <see cref="ValidationAttemptClass.Success"/> when control was
    /// demonstrated, and <see cref="ValidationAttemptClass.Other"/> for a failure no validator classed.
    /// </summary>
    public ValidationAttemptClass Class { get; init; }

    /// <summary>
    /// The address of the Connection Target the attempt last connected to, or tried to, which says
    /// the address family and the network it is in; null when no connection was tried, or the
    /// transport did not say.
    /// </summary>
    public IPAddress? Address { get; init; }

    /// <summary>
    /// How an earlier address of the same Connection Target failed before <see cref="Address"/> was
    /// tried: the first IPv6 address, before the first IPv4 address (<see cref="AddressFallback"/>).
    /// Null when no earlier address was tried, or the transport did not say.
    /// </summary>
    public ValidationAttemptClass? EarlierAddressFailure { get; init; }

    /// <summary>The zone whose authoritative name servers a DNS challenge asked last; null for any other attempt, or one that asked none.</summary>
    public string? Zone { get; init; }

    /// <summary>Control demonstrated.</summary>
    public static ChallengeValidationOutcome Success { get; } = new((ChallengeError?)null);

    /// <summary>Control demonstrated by a record that stops authorizing at the given moment.</summary>
    /// <param name="validUntilUtc">When the record stops authorizing.</param>
    public static ChallengeValidationOutcome SuccessUntil(DateTime validUntilUtc) => new((ChallengeError?)null) { ValidUntilUtc = validUntilUtc };

    /// <summary>Control not demonstrated, for the reason given.</summary>
    /// <param name="type">The ACME problem type, for example <c>urn:ietf:params:acme:error:connection</c>.</param>
    /// <param name="detail">What went wrong, worded for the client's operator, with no exception text in it.</param>
    /// <param name="cause">What was thrown, for the Diagnostic Log.</param>
    public static ChallengeValidationOutcome Failure(string type, string detail, Exception? cause = null) =>
        new(new ChallengeError(type, detail), cause) { Class = ValidationAttemptClass.Other };

    /// <summary>
    /// The same outcome, classed as <paramref name="attemptClass"/>, with what the connection
    /// <paramref name="report"/> says of the address it went to.
    /// </summary>
    /// <param name="attemptClass">How the attempt ended.</param>
    /// <param name="report">The attempt's connection, if it made one.</param>
    public ChallengeValidationOutcome Classed(ValidationAttemptClass attemptClass, ConnectionReport? report = null) => this with
    {
        Class = attemptClass,
        Address = report?.Address,
        EarlierAddressFailure = report?.EarlierAddressFailure,
    };

    /// <summary>Control not demonstrated, because the address policy refused every address the Validation Target had.</summary>
    /// <param name="type">The ACME problem type.</param>
    /// <param name="detail">What was refused, worded for the client's operator.</param>
    public static ChallengeValidationOutcome Refused(string type, string detail) =>
        Failure(type, detail) with { TargetRefused = true };
}
