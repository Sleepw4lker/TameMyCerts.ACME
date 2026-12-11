namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// How an Admin Event is surfaced in the <c>TameMyCerts-ACME/Admin</c> channel. Every Admin Event
/// asks an administrator to act, or says that what they acted on is resolved (ADR 0009).
/// </summary>
public enum AdminEventLevel
{
    /// <summary>A condition has cleared: nothing is left to do.</summary>
    Information,

    /// <summary>A condition an administrator must act on before it costs certificates.</summary>
    Warning,

    /// <summary>A condition that already costs certificates, or will without action now.</summary>
    Error,
}
