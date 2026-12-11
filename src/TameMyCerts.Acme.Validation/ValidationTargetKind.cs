namespace TameMyCerts.Acme.Validation;

/// <summary>
/// What the ACME Server would do to a Validation Target, which is what decides whose address rule
/// applies to it (ADR 0045).
/// </summary>
public enum ValidationTargetKind
{
    /// <summary>A Connection Target: an <c>http-01</c> hop or the <c>tls-alpn-01</c> peer.</summary>
    Connection,

    /// <summary>A Query Target: a name server authoritative for the zone under validation.</summary>
    Query,
}
