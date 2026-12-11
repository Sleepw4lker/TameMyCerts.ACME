namespace TameMyCerts.Acme.Validation;

/// <summary>One step of a Validation attempt that a <see cref="ValidationAttemptBudget"/> can give a limit of its own.</summary>
public enum ValidationStep
{
    /// <summary>A connection to one address of a Connection Target.</summary>
    Connect,

    /// <summary>The <c>tls-alpn-01</c> handshake with a Connection Target, its connection included.</summary>
    TlsHandshake,

    /// <summary>One <c>http-01</c> fetch from a Connection Target, its connection included.</summary>
    HttpFetch,
}
