namespace TameMyCerts.Acme.Tests;

/// <summary>
/// Runs copies of an operation truly in parallel: each starts on a thread-pool thread of its own,
/// waits behind one start barrier until every copy is there, and is let go with the others. The
/// race tests of the SQL Server tier use it; everything a copy needs that is not the race itself
/// (a nonce, a signature) is prepared before the barrier, so that the copies meet at the server.
/// </summary>
/// <remarks>
/// The other race tests interleave deterministically, two contexts saving one after the other or a
/// fake that re-enters the ACME Server. They prove the guards, but not under real parallelism. The
/// fast suite cannot provide that: its one SQLite connection holds one transaction at a time. On
/// SQL Server every context has a connection of its own, so these tests run there and nowhere else.
/// The file is linked into every suite that races, which is why its namespace is none of theirs.
/// </remarks>
public static class AllAtOnce
{
    /// <summary>How many copies race, unless a test says otherwise.</summary>
    public const int Copies = 8;

    /// <summary>Why a race test does not run on SQLite.</summary>
    public const string NeedsSqlServer =
        "A race needs parallel connections, which the fast suite's one SQLite connection cannot give; set " +
        TestDatabaseConnection.SqlServerVariable + " to run it against SQL Server.";

    /// <summary>Skips the test unless the suite runs against SQL Server.</summary>
    public static void RequireSqlServer() =>
        Assert.SkipWhen(TestDatabaseConnection.SqlServer is null, NeedsSqlServer);

    /// <summary>
    /// Starts every operation at once and returns their results in the order given, once all have
    /// finished.
    /// </summary>
    public static async Task<T[]> RunAsync<T>(IReadOnlyList<Func<Task<T>>> operations)
    {
        ArgumentNullException.ThrowIfNull(operations);

        TaskCompletionSource start = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource everyCopyWaiting = new(TaskCreationOptions.RunContinuationsAsynchronously);
        int waiting = 0;

        Task<T>[] running =
        [
            .. operations.Select(operation => Task.Run(async () =>
            {
                if (Interlocked.Increment(ref waiting) == operations.Count)
                {
                    everyCopyWaiting.SetResult();
                }

                await start.Task.ConfigureAwait(false);

                return await operation().ConfigureAwait(false);
            })),
        ];

        // Every copy is at the barrier before any is let go, so none has a head start beyond what
        // the thread pool gives it.
        try
        {
            await everyCopyWaiting.Task.WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
        }
        finally
        {
            start.SetResult();
        }

        return await Task.WhenAll(running).ConfigureAwait(false);
    }

    /// <summary><see cref="RunAsync{T}(IReadOnlyList{Func{Task{T}}})"/> for <paramref name="count"/> copies of one operation.</summary>
    public static Task<T[]> RunAsync<T>(int count, Func<int, Task<T>> operation) =>
        RunAsync<T>([.. Enumerable.Range(0, count).Select(index => (Func<Task<T>>)(() => operation(index)))]);
}
