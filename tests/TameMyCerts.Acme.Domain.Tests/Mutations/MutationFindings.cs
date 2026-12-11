using System.Reflection;
using System.Text.Json;

namespace TameMyCerts.Acme.Tests;

/// <summary>
/// Collects the invariant violations of a mutation run, so that one test reports every mutation
/// that broke an invariant rather than the first, each with the test it broke in, its seed,
/// iteration and bytes. When <see cref="MutationRun.FindingsVariable"/> names a folder, each finding
/// is also written there as a line of JSON, which is what a long run keeps as its artifact.
/// </summary>
public sealed class MutationFindings
{
    private static readonly Lock s_fileLock = new();

    private readonly List<string> _findings = [];

    /// <summary>The test the findings are made in, as the runner names it, its arguments included.</summary>
    private readonly string _target = TestContext.Current.Test?.TestDisplayName ?? "(outside a test)";

    /// <summary>How many mutations were checked.</summary>
    public int Checked { get; private set; }

    /// <summary>
    /// Checks one mutated input. <paramref name="invariant"/> returns what is wrong, or null when
    /// the outcome is allowed; an exception it lets escape is a finding too, since the parser
    /// under test raised it.
    /// </summary>
    public void Check(Mutation mutation, byte[] mutated, Func<string?> invariant)
    {
        Checked++;

        try
        {
            Record(mutation, mutated, invariant());
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Record(mutation, mutated, $"threw {exception}");
        }
    }

    /// <inheritdoc cref="Check"/>
    public async Task CheckAsync(Mutation mutation, byte[] mutated, Func<Task<string?>> invariant)
    {
        Checked++;

        try
        {
            Record(mutation, mutated, await invariant());
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Record(mutation, mutated, $"threw {exception}");
        }
    }

    /// <summary>Fails the test with every finding, and when fewer than <paramref name="minimum"/> mutations were checked.</summary>
    public void AssertNone(int minimum)
    {
        Assert.True(_findings.Count is 0, $"{_findings.Count} of {Checked} mutations broke an invariant:\n" + string.Join("\n", _findings));
        Assert.True(Checked >= minimum, $"Only {Checked} mutations were checked; at least {minimum} were expected.");
    }

    private void Record(Mutation mutation, byte[] mutated, string? violation)
    {
        if (violation is null)
        {
            return;
        }

        _findings.Add($"{_target}: {mutation.Describe(mutated)}: {violation}");
        Write(_target, mutation, mutated, violation);
    }

    /// <summary>
    /// One JSON line per finding, in a file named after the test project: the test, the seed, the
    /// iteration, the kind, the input in base64 and what it broke.
    /// </summary>
    private static void Write(string target, Mutation mutation, byte[] mutated, string violation)
    {
        string? folder = Environment.GetEnvironmentVariable(MutationRun.FindingsVariable);

        if (string.IsNullOrWhiteSpace(folder))
        {
            return;
        }

        string line = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["target"] = target,
            ["seed"] = mutation.Seed,
            ["iteration"] = mutation.Iteration,
            ["kind"] = mutation.Kind,
            ["input"] = Convert.ToBase64String(mutated),
            ["violation"] = violation,
        });
        string file = Path.Combine(folder, $"{Assembly.GetEntryAssembly()?.GetName().Name ?? "findings"}.jsonl");

        lock (s_fileLock)
        {
            Directory.CreateDirectory(folder);
            File.AppendAllText(file, line + "\n");
        }
    }
}
