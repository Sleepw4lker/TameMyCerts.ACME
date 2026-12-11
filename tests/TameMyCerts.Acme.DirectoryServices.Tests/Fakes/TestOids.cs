namespace TameMyCerts.Acme.DirectoryServices.Tests.Fakes;

/// <summary>
/// The <c>msPKI-Cert-Template-OID</c> a forest would have given a test's Certificate Template: one
/// per name, the same on every run, under the arc Active Directory assigns template OIDs from. A
/// test about the OID itself states one instead.
/// </summary>
internal static class TestOids
{
    public static string For(string certificateTemplateName)
    {
        uint hash = 2166136261;

        foreach (char character in certificateTemplateName.ToUpperInvariant())
        {
            hash = unchecked((hash ^ character) * 16777619);
        }

        return $"1.3.6.1.4.1.311.21.8.1000.{hash}";
    }
}
