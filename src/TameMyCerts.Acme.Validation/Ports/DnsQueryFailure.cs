namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>How a DNS query failed, which is all a Challenge's error says about it (ADR 0086).</summary>
public enum DnsQueryFailure
{
    /// <summary>No server could be reached, or the connection broke off.</summary>
    Unreachable,

    /// <summary>The server refused the connection.</summary>
    Refused,

    /// <summary>No answer arrived in time.</summary>
    TimedOut,

    /// <summary>An answer arrived but could not be read, or does not belong to the query.</summary>
    Unreadable,

    /// <summary>The name is not one a DNS query can ask for.</summary>
    NotQueryable,
}
