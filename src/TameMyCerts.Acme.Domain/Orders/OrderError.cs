namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>
/// Why an Order went invalid on finalization, as the problem document its order object carries.
/// A failed Order is the client's only signal that anything went wrong (ADR 0061), so it carries
/// the Certification Authority's own words where there are any.
/// </summary>
/// <param name="Type">One of the <see cref="AcmeProblemTypes"/>.</param>
/// <param name="Detail">What went wrong, worded for the client's user.</param>
public sealed record OrderError(string Type, string Detail);
