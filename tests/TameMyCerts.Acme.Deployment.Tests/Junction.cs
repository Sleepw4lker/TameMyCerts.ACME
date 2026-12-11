using System.Diagnostics;

namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>A directory junction, the reparse point any user may create without a privilege.</summary>
public static class Junction
{
    /// <summary>
    /// Makes <paramref name="link"/> a junction to <paramref name="target"/>, or skips the test where
    /// this host cannot make one.
    /// </summary>
    /// <remarks>
    /// The base class library makes symbolic links, which need a privilege or developer mode; a
    /// junction needs neither, and <c>mklink</c> is the one tool on every Windows host that makes one.
    /// </remarks>
    public static void CreateOrSkip(string link, string target)
    {
        using var mklink = Process.Start(new ProcessStartInfo("cmd.exe", ["/d", "/c", "mklink", "/J", link, target])
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        });
        mklink?.WaitForExit();

        Assert.SkipUnless(
            mklink?.ExitCode == 0 && new DirectoryInfo(link).Attributes.HasFlag(FileAttributes.ReparsePoint),
            "This host could not make a directory junction.");
    }
}
