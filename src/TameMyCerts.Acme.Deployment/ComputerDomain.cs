using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

namespace TameMyCerts.Acme.Deployment;

/// <summary>
/// The domain this computer is joined to, as the operating system reports it, and not the domain
/// of the account the installation runs as.
/// </summary>
/// <remarks>
/// The machine account is <c>DOMAIN\HOST$</c> in the computer's own domain. The environment of the
/// installing administrator names a different one whenever that administrator comes from another
/// domain of the forest, or is a local account.
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
internal static partial class ComputerDomain
{
    private const int NetSetupDomainName = 3;

    /// <summary>The NetBIOS name of the domain, or <see langword="null"/> where the computer is joined to none.</summary>
    public static string? Find()
    {
        int error = NetGetJoinInformation(null, out nint buffer, out int status);

        if (error != 0)
        {
            throw new System.ComponentModel.Win32Exception(error);
        }

        try
        {
            return status == NetSetupDomainName ? Marshal.PtrToStringUni(buffer) : null;
        }
        finally
        {
            _ = NetApiBufferFree(buffer);
        }
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetGetJoinInformation(string? server, out nint nameBuffer, out int bufferType);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("netapi32.dll")]
    private static partial int NetApiBufferFree(nint buffer);
}
