using TameMyCerts.Acme.Tests;
using Xunit.Sdk;

namespace TameMyCerts.Acme.Domain.Tests.Mutations;

/// <summary>
/// Self-tests of the long-run mode (#1124): what the two variables are read as, that the fast run
/// is the generators exactly as written, that a long run keeps the fast run's mutations as its
/// first and adds rounds whose seeds a finding names, and that a finding names the test it broke
/// in beside its seed, iteration and bytes.
/// </summary>
public sealed class MutationRunTests
{
    private static readonly byte[] s_sample = [0x30, 0x05, 0x02, 0x01, 0x05, 0x05, 0x00];

    [Theory]
    [InlineData(null, null)]
    [InlineData("", "")]
    [InlineData("  ", " ")]
    [InlineData("1", "0")]
    [InlineData("1", "0..0")]
    public void Unset_or_blank_variables_ask_for_the_fast_run(string? iterations, string? seeds)
    {
        var run = MutationRun.Parse(iterations, seeds);

        Assert.Equal(MutationRun.Fast, run);
        Assert.False(run.IsLongRun);
    }

    [Theory]
    [InlineData("100", null, 100, 0, 0)]
    [InlineData(null, "1..9", 1, 1, 9)]
    [InlineData(" 10 ", " 0..2000 ", 10, 0, 2000)]
    [InlineData("3", "7", 3, 7, 7)]
    public void Set_variables_ask_for_a_long_run(string? iterations, string? seeds, int multiplier, int first, int last)
    {
        var run = MutationRun.Parse(iterations, seeds);

        Assert.Equal(new MutationRun(multiplier, first, last), run);
        Assert.True(run.IsLongRun);
    }

    [Theory]
    [InlineData("0", null)]
    [InlineData("-1", null)]
    [InlineData("1.5", null)]
    [InlineData("ten", null)]
    [InlineData(null, "5..3")]
    [InlineData(null, "-1..3")]
    [InlineData(null, "0..2001")]
    [InlineData(null, "0..1..2")]
    [InlineData(null, "..")]
    [InlineData(null, "0-9")]
    public void A_value_the_variable_does_not_take_is_refused_naming_the_variable(string? iterations, string? seeds)
    {
        InvalidOperationException refused = Assert.Throws<InvalidOperationException>(() => MutationRun.Parse(iterations, seeds));

        Assert.StartsWith(iterations is null ? MutationRun.SeedsVariable : MutationRun.IterationsVariable, refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_fast_run_hands_each_generator_its_seed_and_count_once()
    {
        List<(int Seed, int Count)> calls = [];

        Mutation[] mutations = [.. MutationRun.Fast.Expand(9119, 40, (seed, count) =>
        {
            calls.Add((seed, count));
            return Mutator.Bytes(s_sample, seed, count, MutationRun.Fast);
        })];

        Assert.Equal([(9119, 40)], calls);
        Assert.Equal(Describe(Mutator.Bytes(s_sample, 9119, 40, MutationRun.Fast)), Describe(mutations));
    }

    [Fact]
    public void A_long_run_begins_with_the_fast_run_and_adds_rounds_each_naming_its_own_seed()
    {
        MutationRun run = new(3, 0, 2);

        Mutation[] mutations = [.. Mutator.Bytes(s_sample, 7, 10, run)];

        Assert.Equal(3 * 30, mutations.Length);
        Assert.Equal(Describe(Mutator.Bytes(s_sample, 7, 10, MutationRun.Fast)), Describe(mutations[..10]));
        Assert.Equal([7, 1_000_007, 2_000_007], mutations.Select(mutation => mutation.Seed).Distinct());
        Assert.All(mutations.Chunk(30), round => Assert.Equal(Enumerable.Range(0, 30), round.Select(mutation => mutation.Iteration)));

        // A finding names its round's seed, and that seed alone reproduces it.
        Mutation reported = mutations[75];
        Assert.Equal(
            Describe([reported]),
            Describe([Mutator.Bytes(s_sample, reported.Seed, reported.Iteration + 1, MutationRun.Fast).Last()]));
    }

    [Fact]
    public void An_upper_bound_written_for_the_fast_run_grows_with_the_mutations_a_long_run_makes()
    {
        Assert.Equal(30, MutationRun.Fast.Scaled(30));
        Assert.Equal(300, new MutationRun(10, 0, 0).Scaled(30));
        Assert.Equal(600, new MutationRun(10, 4, 5).Scaled(30));
    }

    [Fact]
    public void A_long_run_reaches_every_seeded_generator()
    {
        MutationRun run = new(2, 1, 1);

        Assert.Equal(20, Mutator.Bytes(s_sample, 1, 10, run).Count());
        Assert.Equal(20, Mutator.DerLengths(s_sample, 1, 10, run).Count());
        Assert.Equal(20, Mutator.Text("a=b;c=d", 1, 10, run).Count());
        Assert.All(Mutator.Text("a=b;c=d", 1, 10, run), mutation => Assert.Equal(MutationRun.SeedOf(1, 1), mutation.Seed));
    }

    [Fact]
    public void A_finding_names_the_test_its_seed_its_iteration_and_its_input_in_base64()
    {
        MutationFindings findings = new();
        Mutation mutation = Mutator.Bytes(s_sample, 7, 1, MutationRun.Fast).Single();
        byte[] mutated = mutation.Apply(s_sample);

        findings.Check(mutation, mutated, () => "broken on purpose");
        findings.Check(mutation, mutated, () => null);

        TrueException failure = Assert.Throws<TrueException>(() => findings.AssertNone(minimum: 2));
        Assert.Contains("1 of 2 mutations broke an invariant", failure.Message, StringComparison.Ordinal);
        Assert.Contains(
            $"{TestContext.Current.Test!.TestDisplayName}: seed 7, iteration 0 ({mutation.Kind}); mutated bytes (base64): {Convert.ToBase64String(mutated)}: broken on purpose",
            failure.Message,
            StringComparison.Ordinal);
    }

    private static string[] Describe(IEnumerable<Mutation> mutations) =>
        [.. mutations.Select(mutation => mutation.Describe(mutation.Apply(s_sample)))];
}
