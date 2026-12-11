namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>
/// Why a Validation attempt failed, as the problem document a Challenge carries once it is invalid.
/// </summary>
/// <param name="Type">One of the <see cref="AcmeProblemTypes"/>.</param>
/// <param name="Detail">What the server owner should look at, worded for them.</param>
public sealed record ChallengeError(string Type, string Detail);
