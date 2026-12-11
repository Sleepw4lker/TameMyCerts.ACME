namespace TameMyCerts.Acme.Validation;

/// <summary>
/// How one Validation attempt ended, by the layer it reached: the attempt's failure class, or
/// <see cref="Success"/>. It is for the ACME Server's own use, the Diagnostic Log and the egress
/// aggregator (<see cref="ValidationEgressMonitor"/>), and never reaches a Challenge's error,
/// whose wording it does not change.
/// </summary>
/// <remarks>
/// One failed attempt looks the same whether the cause is the ACME Server's own firewall or the
/// client's host. The class is what lets attempts be counted across Accounts and networks, which is
/// where that difference shows.
/// </remarks>
public enum ValidationAttemptClass
{
    /// <summary>Control was demonstrated.</summary>
    Success,

    /// <summary>A connection to a Connection Target was not answered in time: nothing came back.</summary>
    ConnectTimeout,

    /// <summary>This host has no route to the Connection Target's network.</summary>
    NetworkUnreachable,

    /// <summary>The Connection Target's host could not be reached: a router reported it unreachable.</summary>
    HostUnreachable,

    /// <summary>The Validation Target answered the connection with a refusal.</summary>
    Refused,

    /// <summary>A <c>tls-alpn-01</c> connection was made, and the TLS handshake or what it presented failed.</summary>
    Tls,

    /// <summary>An <c>http-01</c> connection was made, and what the host answered, or failed to, did not prove control.</summary>
    HttpAnswer,

    /// <summary>No authoritative name server of the zone answered a query at all: none could be reached, or none answered in time.</summary>
    DnsNoAnswer,

    /// <summary>An authoritative name server answered, and what it answered did not prove control.</summary>
    DnsAnswer,

    /// <summary>
    /// The attempt ended before a Validation Target was reached, or in a way no other class
    /// describes: a name that does not resolve, an address this ACME Server does not validate
    /// against, a failure of the host's own resolvers.
    /// </summary>
    Other,
}
