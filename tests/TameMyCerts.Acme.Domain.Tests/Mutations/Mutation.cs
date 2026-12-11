namespace TameMyCerts.Acme.Tests;

/// <summary>
/// One deterministic change to a known-good sample, as <see cref="Mutator"/> chose it: the seed and
/// iteration it came from, what kind of change it is, and the change itself. The change is applied
/// to a sample rather than stored as bytes, so that a sample that differs only where the change does
/// not reach (a fresh nonce, a fresh ECDSA signature) is mutated the same way every run.
/// </summary>
/// <param name="Seed">The seed of the <see cref="Mutator"/> call that produced it.</param>
/// <param name="Iteration">Its position among the mutations of that call.</param>
/// <param name="Kind">What the change is, in words, with its position and values.</param>
/// <param name="Edit">The change, applied to the sample's bytes.</param>
public sealed record Mutation(int Seed, int Iteration, string Kind, Func<byte[], byte[]> Edit)
{
    /// <summary>The sample with this change made.</summary>
    public byte[] Apply(byte[] sample) => Edit(sample);

    /// <summary>
    /// What a failure message says: enough to reproduce the input exactly, the mutated bytes
    /// themselves included, since a sample with a nonce in it is never sent twice.
    /// </summary>
    public string Describe(byte[] mutated) =>
        $"seed {Seed}, iteration {Iteration} ({Kind}); mutated bytes (base64): {Convert.ToBase64String(mutated)}";

    /// <summary>
    /// A mutation a seeded run reported, replayed from the bytes its failure message gave rather
    /// than by running the generator again: a later change to <see cref="Mutator"/> or to the
    /// sample shifts what a seed and iteration produce, and would quietly turn a regression entry
    /// into another input. The seed, iteration and kind are those of the report, kept to say where
    /// the input came from; whatever it is applied to, it yields exactly those bytes.
    /// </summary>
    public static Mutation Recorded(int seed, int iteration, string kind, string base64)
    {
        byte[] mutated = Convert.FromBase64String(base64);

        return new Mutation(seed, iteration, kind, _ => (byte[])mutated.Clone());
    }
}
