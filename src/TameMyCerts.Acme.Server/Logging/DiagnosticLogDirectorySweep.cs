namespace TameMyCerts.Acme.Server.Logging;

/// <summary>
/// Bounds what the Diagnostic Log directory holds, by age and by count. Files are per process,
/// so that overlapped application pool recycling — two workers briefly coexisting — needs no file
/// sharing at all; the price is that a finished worker's files stay until someone removes them,
/// and this does: at every start and then hourly (<see cref="DiagnosticLogSweepWorkUnit"/>).
/// </summary>
public static class DiagnosticLogDirectorySweep
{
    /// <summary>
    /// Deletes the files last written more than <paramref name="retainedDays"/> days before
    /// <paramref name="now"/>, then the oldest files beyond <paramref name="retainedFileCountLimit"/>,
    /// newest first by last write: whichever limit is reached first deletes. The newest file of
    /// the process <paramref name="currentProcessId"/> is the one being written and is never
    /// touched. A file that cannot be deleted — another worker still writing it holds it open —
    /// is left alone, as is a directory that does not exist yet, and one that cannot be listed:
    /// a bad log directory degrades readiness and never stops the start (ADR 0028), and the
    /// startup check is what reports it (<see cref="DiagnosticLogStartupCheck"/>). Returns how many went.
    /// </summary>
    public static int Run(string directory, int retainedFileCountLimit, int retainedDays, DateTimeOffset now, int currentProcessId)
    {
        if (!Directory.Exists(directory))
        // Stryker disable once Block: listing a directory that does not exist throws DirectoryNotFoundException, an IOException, which the catch below answers with the same 0
        {
            return 0;
        }

        List<FileInfo> files;

        try
        {
            files = [.. new DirectoryInfo(directory)
                .EnumerateFiles(DiagnosticLogOptions.FileNamePrefix + "*" + DiagnosticLogOptions.FileNameExtension)
                .OrderByDescending(file => file.LastWriteTimeUtc)];
        }
        catch (UnauthorizedAccessException)
        {
            // The Enrollment Identity may write here but not list; nothing can be swept.
            return 0;
        }
        catch (IOException)
        {
            // The directory went, or its volume did, between the check and the listing.
            return 0;
        }

        string ownPrefix = DiagnosticLogOptions.ProcessFilePrefix(currentProcessId);
        FileInfo? current = files.FirstOrDefault(file => file.Name.StartsWith(ownPrefix, StringComparison.Ordinal));
        DateTime cutoff = now.UtcDateTime - TimeSpan.FromDays(retainedDays);
        IEnumerable<FileInfo> expired = files.Where(file => file.LastWriteTimeUtc < cutoff);
        IEnumerable<FileInfo> beyondCount = files.Skip(retainedFileCountLimit);
        HashSet<FileInfo> doomed = [.. expired, .. beyondCount];
        doomed.Remove(current!);
        int deleted = 0;

        foreach (FileInfo file in doomed)
        {
            try
            {
                file.Delete();
                deleted++;
            }
            catch (IOException)
            {
                // Held open by a worker that is still writing it; it is that worker's to keep.
            }
            catch (UnauthorizedAccessException)
            {
                // Not ours to delete; the operator's, or the ACL is wrong, and the readiness check says so.
            }
        }

        return deleted;
    }
}
