using System.Runtime.ExceptionServices;

namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>The tests' own directories go when the test does, junctions in them included.</summary>
public sealed class TemporaryDirectoryTests
{
    [Fact]
    public void A_junction_inside_is_unlinked_without_a_failing_call_and_what_it_points_to_is_left_alone()
    {
        // Deleting a tree in one call asks the mount point manager to unmount every junction in it,
        // which refuses one that is no volume's: with access denied when the account is not elevated,
        // and with "The parameter is incorrect" when it is, as in the lab's ElevatedTiers phase.
        // Nothing caught the second, so every junction test failed there on the way out.
        using TemporaryDirectory elsewhere = new();
        string kept = Path.Combine(elsewhere.Path, "kept.txt");
        File.WriteAllText(kept, "");
        TemporaryDirectory parent = new();
        try
        {
            Junction.CreateOrSkip(Path.Combine(parent.Path, "logs"), elsewhere.Path);
        }
        catch
        {
            parent.Dispose();
            throw;
        }

        List<Exception> raised = [];
        int thread = Environment.CurrentManagedThreadId;
        void Record(object? sender, FirstChanceExceptionEventArgs e)
        {
            if (Environment.CurrentManagedThreadId == thread)
            {
                raised.Add(e.Exception);
            }
        }

        AppDomain.CurrentDomain.FirstChanceException += Record;
        try
        {
            parent.Dispose();
        }
        finally
        {
            AppDomain.CurrentDomain.FirstChanceException -= Record;
        }

        Assert.Empty(raised);
        Assert.False(Directory.Exists(parent.Path));
        Assert.True(File.Exists(kept));
    }
}
