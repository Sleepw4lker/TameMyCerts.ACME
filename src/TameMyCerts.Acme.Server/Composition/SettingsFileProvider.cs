using Microsoft.Extensions.Configuration.Json;
using Microsoft.Extensions.Primitives;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>
/// Reads a <see cref="SettingsFileSource"/>: at startup as the framework does, so that a file that
/// cannot be read or is not valid JSON stops the start; on every later reading, keeping the
/// previous data when the file is missing, cannot be read or does not parse.
/// </summary>
/// <remarks>
/// A reading that fails raises no reload, so no section is rebound, and is reported to the
/// <see cref="Judge"/> under the file's name: an Error in the Diagnostic Log, Audit Event 4003 and
/// the readiness report's degraded <c>configuration</c> member, until a reading of the file
/// succeeds. A deleted file therefore takes effect only at the next start. An optional file that
/// was absent at the last good reading, as at the start, and is still absent is no change and is
/// read as empty, as the framework reads it.
/// </remarks>
public sealed class SettingsFileProvider : JsonConfigurationProvider
{
    private readonly IDisposable? _watch;
    private bool _loaded;
    private bool _found;

    /// <summary>Reads the file <paramref name="source"/> names, and watches it when the source says so.</summary>
    /// <param name="source">The settings file.</param>
    public SettingsFileProvider(SettingsFileSource source)
        : base(source)
    {
        if (source.WatchForChanges)
        {
            _watch = ChangeToken.OnChange(
                () => source.FileProvider!.Watch(source.Path!),
                () =>
                {
                    // An editor's save fires the watcher before the file is complete; the
                    // framework's watcher waits the same delay for the same reason.
                    Thread.Sleep(source.ReloadDelay);
                    Load();
                });
        }
    }

    /// <summary>Where a reading after the first is judged; nowhere until the application is built.</summary>
    public ConfigurationReloadJudge? Judge { get; set; }

    /// <inheritdoc/>
    public override void Load()
    {
        if (!_loaded)
        {
            // There is no last good reading yet: a file that does not parse stops the start.
            base.Load();
            _loaded = true;
            _found = Found();

            // Stryker disable once Statement : no judge is bound before the first reading, so reading the file again reports to nobody and changes nothing
            return;
        }

        // The framework replaces the data only once the file has parsed, and raises the reload
        // only then; on a failure, both the data and the options built from it stay as they were.
        // A file that is gone it would read as empty and reload, so a file the last good reading
        // found is caught before that; one that was not there then and is not now is read as
        // before, as empty.
        string file = Source.Path!;
        bool found = Found();

        if (_found && !found)
        {
            Judge?.Accepts(
                file,
                [$"{file} was not found, so none of it was applied and its previous contents stay in force; a settings file deleted on purpose takes effect at the next start."]);

            return;
        }

        try
        {
            base.Load();
        }
        catch (InvalidDataException exception)
        {
            Judge?.Accepts(
                file,
                [$"{file} is not valid JSON, so none of it was applied and its previous contents stay in force: {exception.GetBaseException().Message}"]);

            return;
        }
        catch (IOException exception)
        {
            // Held open by the program writing it, or gone between the check and the opening.
            Unreadable(file, exception);

            return;
        }
        catch (UnauthorizedAccessException exception)
        {
            // The application pool identity was denied read access.
            Unreadable(file, exception);

            return;
        }

        _found = found;
        Judge?.Accepts(file, []);
    }

    private bool Found() => Source.FileProvider!.GetFileInfo(Source.Path!).Exists;

    private void Unreadable(string file, Exception exception) =>
        Judge?.Accepts(
            file,
            [$"{file} could not be read, so none of it was applied and its previous contents stay in force; save the file again once the program writing it has closed it: {exception.Message}"]);

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        _watch?.Dispose();
        // Stryker disable once Statement : the base disposes only the framework's own watcher, which is never started since ReloadOnChange stays off
        base.Dispose(disposing);
    }
}
