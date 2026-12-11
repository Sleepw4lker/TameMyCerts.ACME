using System.Globalization;

namespace TameMyCerts.Acme.Tests;

/// <summary>
/// How far the seeded generators go: the fast suite's own seeds and counts, or a long run started
/// by hand that multiplies every count and repeats every seed in further rounds. Read once from
/// two environment variables; with neither set, every generator yields exactly the mutations it
/// always has, so the fast suite's test count and runtime stay what they are.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="IterationsVariable"/> is a whole number of at least 1, the factor every count is
/// multiplied by. <see cref="SeedsVariable"/> is a range of seed rounds, <c>first..last</c> or a
/// single round: round 0 is the fast suite's own seeds, and round <c>r</c> adds
/// <c>r * </c><see cref="RoundStride"/> to each, far enough apart that the seeds a suite counts up
/// from never meet those of another round. A mutation carries the seed of its round, so a finding
/// of a long run names the seed and iteration that reproduce it, and the bytes that replay it.
/// </para>
/// <para>
/// The generators that are not random (truncations, re-encodings, structural edits) enumerate every
/// change they know already; a long run leaves them as they are.
/// </para>
/// </remarks>
/// <param name="Multiplier">The factor every seeded generator's count is multiplied by.</param>
/// <param name="FirstRound">The first seed round.</param>
/// <param name="LastRound">The last seed round, inclusive.</param>
public sealed record MutationRun(int Multiplier, int FirstRound, int LastRound)
{
    /// <summary>The factor every seeded generator's count is multiplied by; unset, 1.</summary>
    public const string IterationsVariable = "TAMEMYCERTS_ACME_MUTATION_ITERATIONS";

    /// <summary>The seed rounds, <c>first..last</c> or one round; unset, round 0 alone.</summary>
    public const string SeedsVariable = "TAMEMYCERTS_ACME_MUTATION_SEEDS";

    /// <summary>A folder each finding is also written to, one JSON line per finding in a file per test project; unset, nowhere.</summary>
    public const string FindingsVariable = "TAMEMYCERTS_ACME_MUTATION_FINDINGS";

    /// <summary>What one seed round adds to every seed.</summary>
    public const int RoundStride = 1_000_000;

    /// <summary>The last round whose seeds still fit an <see cref="int"/> above every seed the suites use.</summary>
    public const int MaximumRound = 2_000;

    private static readonly Lazy<MutationRun> s_current = new(() => Parse(
        Environment.GetEnvironmentVariable(IterationsVariable),
        Environment.GetEnvironmentVariable(SeedsVariable)));

    /// <summary>The fast suite: round 0, every count as written.</summary>
    public static MutationRun Fast { get; } = new(1, 0, 0);

    /// <summary>The run the environment asks for, <see cref="Fast"/> when it asks for nothing.</summary>
    public static MutationRun Current => s_current.Value;

    /// <summary>Whether this run goes further than the fast suite.</summary>
    public bool IsLongRun => this != Fast;

    /// <summary>The run two variable values ask for; null or blank values leave the fast suite's.</summary>
    /// <exception cref="InvalidOperationException">A value is neither blank nor what the variable takes.</exception>
    public static MutationRun Parse(string? iterations, string? seeds)
    {
        int multiplier = 1;

        if (!string.IsNullOrWhiteSpace(iterations)
            && (!int.TryParse(iterations.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out multiplier) || multiplier < 1))
        {
            throw new InvalidOperationException(
                $"{IterationsVariable} is '{iterations}'; it takes a whole number of at least 1, the factor every seeded generator's count is multiplied by.");
        }

        int first = 0;
        int last = 0;

        if (!string.IsNullOrWhiteSpace(seeds))
        {
            string[] bounds = seeds.Trim().Split("..");

            if (bounds.Length > 2 || !TryRound(bounds[0], out first) || !TryRound(bounds[^1], out last) || last < first)
            {
                throw new InvalidOperationException(
                    $"{SeedsVariable} is '{seeds}'; it takes a range of seed rounds 'first..last' or one round, each from 0 to {MaximumRound}, round 0 being the fast suite's own seeds.");
            }
        }

        return new MutationRun(multiplier, first, last);
    }

    /// <summary>How many times the fast suite's seeded mutations this run makes: the multiplier, once per round.</summary>
    public int Factor => checked(Multiplier * (LastRound - FirstRound + 1));

    /// <summary>
    /// An upper bound a suite writes for its fast run's counts, such as how many mutated inputs at
    /// most are accepted, scaled to this run; in the fast run, the bound as written.
    /// </summary>
    public int Scaled(int bound) => checked(bound * Factor);

    /// <summary>The seed <paramref name="seed"/> stands for in <paramref name="round"/>.</summary>
    public static int SeedOf(int seed, int round) => seed + (round * RoundStride);

    /// <summary>
    /// What a seeded generator yields in this run: <paramref name="generate"/> called once per seed
    /// round, with that round's seed and the count multiplied.
    /// </summary>
    public IEnumerable<Mutation> Expand(int seed, int count, Func<int, int, IEnumerable<Mutation>> generate)
    {
        int scaled = checked(count * Multiplier);

        for (int round = FirstRound; round <= LastRound; round++)
        {
            foreach (Mutation mutation in generate(SeedOf(seed, round), scaled))
            {
                yield return mutation;
            }
        }
    }

    private static bool TryRound(string text, out int round) =>
        int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out round) && round <= MaximumRound;
}
