namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>
/// The handle the Diagnostic Log directory step holds on each level of the path while it runs.
/// </summary>
public sealed class DirectoryHandleTests
{
    [Fact]
    public void A_directory_held_open_cannot_be_renamed()
    {
        // Windows checks share modes only for a handle that holds data access. Without it, the
        // delete sharing the handle refuses would stop nothing, and a level could be renamed away
        // and something else put at its name while the step runs.
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");
        Directory.CreateDirectory(path);

        using (DirectoryHandle.Open(path))
        {
            Assert.Throws<IOException>(() => Directory.Move(path, path + "-renamed"));
        }

        Directory.Move(path, path + "-renamed");
        Assert.True(Directory.Exists(path + "-renamed"));
    }
}
