namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>
/// A query that got no usable answer: the server was unreachable, did not respond in time, or sent
/// something that could not be read.
/// </summary>
/// <remarks>
/// What a Challenge's error says of it comes from <see cref="Failure"/> alone. The message may carry
/// the platform's or the DNS library's own words, which can name this host's resolvers, so it is for
/// the Diagnostic Log only (ADR 0086).
/// </remarks>
/// <param name="failure">How the query failed.</param>
/// <param name="message">What happened, for the Diagnostic Log.</param>
/// <param name="innerException">What the platform or the DNS library threw, if anything.</param>
public sealed class DnsQueryException(DnsQueryFailure failure, string message, Exception? innerException = null)
    : Exception(message, innerException)
{
    /// <summary>How the query failed.</summary>
    public DnsQueryFailure Failure { get; } = failure;
}
