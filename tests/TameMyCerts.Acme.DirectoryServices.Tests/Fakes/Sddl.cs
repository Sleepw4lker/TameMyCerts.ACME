using System.Security.AccessControl;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Fakes;

/// <summary>Security descriptors as the directory returns them: binary, built here from SDDL.</summary>
internal static class Sddl
{
    private const string EnrollRight = "0e10c968-78fb-11d2-90d4-00c04f79dc55";

    public static byte[] GrantingEnrollTo(string sid) => Bytes($"O:BAG:BAD:(OA;;CR;{EnrollRight};;{sid})");

    public static byte[] GrantingEnrollToAuthenticatedUsers() => GrantingEnrollTo("S-1-5-11");

    public static byte[] GrantingEnrollToNobody() => Bytes("O:BAG:BAD:");

    public static byte[] Bytes(string sddl)
    {
        RawSecurityDescriptor descriptor = new(sddl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);

        return bytes;
    }
}
