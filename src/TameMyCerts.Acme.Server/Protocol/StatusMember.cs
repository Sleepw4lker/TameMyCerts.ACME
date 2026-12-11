namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The <c>status</c> member a client may put in a POST to an Account (RFC 8555 §7.3.6) or an
/// Authorization (§7.5.2). The one value it may carry is <c>deactivated</c>; anything else is
/// asking for a transition only the ACME Server makes.
/// </summary>
public static class StatusMember
{
    /// <summary>The one status a client may ask for.</summary>
    public const string Deactivated = "deactivated";
}
