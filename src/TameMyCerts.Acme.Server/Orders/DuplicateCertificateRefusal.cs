namespace TameMyCerts.Acme.Server.Orders;

/// <summary>
/// That the duplicate certificate limit is spent for an Identifier set, and under which limit, as
/// it stood when it was asked (ADR 0076).
/// </summary>
/// <param name="RetryAfter">How long until the next certificate for the Identifier set may be ordered.</param>
/// <param name="Count">How many certificates the limit allows in a window.</param>
/// <param name="Window">How far back certificates are counted.</param>
public sealed record DuplicateCertificateRefusal(TimeSpan RetryAfter, int Count, TimeSpan Window);
