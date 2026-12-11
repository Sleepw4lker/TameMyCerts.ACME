using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// The names of the custom Application Policies of the forest, from its OID container: what the
/// Certificate Templates console shows for an extended key usage no table knows.
/// </summary>
internal static class ApplicationPolicyNames
{
    /// <summary>
    /// The <c>flags</c> value of an <c>msPKI-Enterprise-Oid</c> object that defines an application
    /// policy (the console's "Application Policies"); 1 is a Certificate Template and 2 an issuance
    /// policy (MS-ADSC, class msPKI-Enterprise-Oid).
    /// </summary>
    public const int ApplicationPolicy = 3;

    /// <summary>
    /// The names, built-in table included. An object with no <c>displayName</c> or no OID names
    /// nothing, and where two objects carry the same OID the first one read stands.
    /// </summary>
    public static ExtendedKeyUsageNames From(IReadOnlyList<EnterpriseOidEntry>? entries)
    {
        Dictionary<string, string> names = new(StringComparer.Ordinal);

        foreach (EnterpriseOidEntry entry in entries ?? [])
        {
            if (entry.Flags is ApplicationPolicy
                && entry.Oid.Length > 0
                && entry.DisplayName.Length > 0)
            {
                names.TryAdd(entry.Oid, entry.DisplayName);
            }
        }

        return new ExtendedKeyUsageNames(names);
    }
}
