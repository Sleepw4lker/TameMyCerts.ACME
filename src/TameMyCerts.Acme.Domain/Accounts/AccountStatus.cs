namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>The states RFC 8555 §7.1.2 gives an Account.</summary>
public enum AccountStatus
{
    /// <summary>Registered and in use: requests signed with its key are honoured.</summary>
    Valid,

    /// <summary>The client deactivated it. Nothing signed with its key is honoured again.</summary>
    Deactivated,

    /// <summary>An administrator revoked it. Nothing signed with its key is honoured again.</summary>
    Revoked,
}
