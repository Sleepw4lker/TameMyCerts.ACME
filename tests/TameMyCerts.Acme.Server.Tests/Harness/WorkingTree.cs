namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// The working tree the test binaries were built from, for the tests that hold a committed file — a
/// manifest, a settings file, a document — to the code.
/// </summary>
public static class WorkingTree
{
    /// <summary>The working tree's root: the directory the solution file is in.</summary>
    public static string Root { get; } = Find();

    /// <summary>
    /// Whether the User Guide's sources (<c>docs/operations</c>, <c>docs/clients</c>) are here. The
    /// published GitHub snapshot leaves them out (ADR 0040), and the tests that hold them to the
    /// code skip there instead of failing.
    /// </summary>
    public static bool HasGuideSources { get; } = Directory.Exists(Path.Combine(Root, "docs", "operations"));

    /// <summary>Skips the calling test when the User Guide's sources are not part of this working tree.</summary>
    public static void RequireGuideSources() =>
        Assert.SkipUnless(HasGuideSources, "The User Guide sources are not part of this distribution (ADR 0040).");

    private static string Find()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "TameMyCerts.Acme.slnx")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("The working tree's root was not found above the test binaries.");
    }
}
