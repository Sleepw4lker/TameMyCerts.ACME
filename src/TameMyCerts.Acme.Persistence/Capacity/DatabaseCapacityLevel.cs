namespace TameMyCerts.Acme.Persistence.Capacity;

/// <summary>How close the database is to its size limit, in the three steps that change what the ACME Server does (ADR 0021).</summary>
public enum DatabaseCapacityLevel
{
    /// <summary>Below the warning threshold. Nothing to do.</summary>
    Normal,

    /// <summary>Past the warning threshold: an administrator is warned, and everything still works.</summary>
    Warning,

    /// <summary>
    /// At the limit: Order and Account creation are refused, so that what is left is kept for
    /// revocation, certificate retrieval and renewal information.
    /// </summary>
    Full,
}
