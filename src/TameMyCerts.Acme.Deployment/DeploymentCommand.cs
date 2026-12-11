namespace TameMyCerts.Acme.Deployment;

/// <summary>
/// Raised when the command line cannot be read, or asks for something that is not there. Separate
/// from every other failure because the answer to it is the usage text rather than a diagnosis.
/// </summary>
public sealed class DeploymentUsageException(string message) : Exception(message);

/// <summary>One verb and its named options, as the installer passes them.</summary>
/// <remarks>
/// <para>
/// Options are <c>--name value</c> and nothing else: no short forms, no flags, no positional
/// arguments beyond the verb. The caller is an installer's custom action, which writes exactly what
/// it is told to, and an administrator following the documentation. Neither is served by a syntax
/// with corners, and every corner would be one more thing to get right while a deployment is
/// half-finished.
/// </para>
/// <para>
/// Strictness is deliberate. A misspelled option that was quietly ignored would leave the step
/// looking as though it had done what was asked — the Enrollment Identity ungranted, the log
/// directory unprotected — and nothing would say so until it mattered.
/// </para>
/// </remarks>
public sealed record DeploymentCommand(string Verb, IReadOnlyDictionary<string, string> Options)
{
    /// <summary>The options whose value is a file or a directory, and is used and written normalized.</summary>
    public static readonly IReadOnlySet<string> PathOptions =
        new HashSet<string>(
            [DeploymentRunner.PathOption, DeploymentRunner.SettingsOption, DeploymentRunner.LogDirectoryOption],
            StringComparer.Ordinal);

    /// <summary>
    /// A path as the tool uses and writes it: full, and without a trailing separator except at a
    /// root, so that <c>D:\Logs</c>, <c>D:\Logs\</c> and <c>D:\Logs\.</c> are one directory. A value
    /// of nothing stays nothing, which is how the installer leaves an option out.
    /// </summary>
    /// <remarks>
    /// The installer passes a directory as <c>"[PROPERTY]\."</c>. A property ending in a backslash
    /// would otherwise put it right before the closing quote, where the Windows argument rules read
    /// the two as a literal quote and run the value on into the next option.
    /// </remarks>
    public static string NormalizedPath(string value) =>
        string.IsNullOrWhiteSpace(value) ? value : Path.TrimEndingDirectorySeparator(Path.GetFullPath(value));

    /// <summary>Reads the verb and its <c>--name value</c> options from the command line.</summary>
    /// <param name="arguments">The verb first, then the options in pairs.</param>
    /// <exception cref="DeploymentUsageException">
    /// The verb is missing, an argument is not an option, an option has no value, or an option is given twice.
    /// </exception>
    public static DeploymentCommand Parse(string[] arguments)
    {
        if (arguments.Length == 0)
        {
            throw new DeploymentUsageException("A verb is required.");
        }

        Dictionary<string, string> options = new(StringComparer.Ordinal);

        for (int index = 1; index < arguments.Length; index += 2)
        {
            string name = arguments[index];

            if (!name.StartsWith("--", StringComparison.Ordinal))
            {
                throw new DeploymentUsageException($"'{name}' is not an option: options are written --name value.");
            }

            if (index + 1 == arguments.Length)
            {
                throw new DeploymentUsageException($"{name} was given without a value.");
            }

            string value = PathOptions.Contains(name) ? NormalizedPath(arguments[index + 1]) : arguments[index + 1];

            if (!options.TryAdd(name, value))
            {
                throw new DeploymentUsageException($"{name} was given more than once.");
            }
        }

        return new DeploymentCommand(arguments[0], options);
    }

    /// <summary>The option's value, or a refusal naming the verb that needed it.</summary>
    public string Required(string option) =>
        Options.TryGetValue(option, out string? value) && !string.IsNullOrWhiteSpace(value)
            ? value
            : throw new DeploymentUsageException($"{Verb} needs {option}.");

    /// <summary>The option's value, or the given one where the installer left it out.</summary>
    public string Optional(string option, string fallback) =>
        Options.TryGetValue(option, out string? value) && !string.IsNullOrWhiteSpace(value) ? value : fallback;
}
