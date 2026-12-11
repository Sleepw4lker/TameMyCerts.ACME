namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>
/// What a name server answered: the response code of the header, whether the server answered
/// with authority, and every record of the answer section. Records are not filtered — an answer
/// may carry more than was asked, a CNAME chain for one — and reading it is Validation's business.
/// </summary>
/// <param name="ResponseCode">The RCODE of RFC 1035 §4.1.1: <see cref="NoError"/>, <see cref="NameError"/> or another.</param>
/// <param name="Authoritative">The AA bit: the server holds the zone the name is in, rather than answering from a cache or with a referral.</param>
/// <param name="Records">The answer section.</param>
public sealed record DnsAnswer(int ResponseCode, bool Authoritative, IReadOnlyList<DnsRecord> Records)
{
    /// <summary>NOERROR: the query succeeded, though the answer section may still be empty.</summary>
    public const int NoError = 0;

    /// <summary>SERVFAIL: the server could not answer the query.</summary>
    public const int ServerFailure = 2;

    /// <summary>NXDOMAIN: the name does not exist.</summary>
    public const int NameError = 3;

    /// <summary>REFUSED: the server would not answer the query.</summary>
    public const int Refused = 5;
}
