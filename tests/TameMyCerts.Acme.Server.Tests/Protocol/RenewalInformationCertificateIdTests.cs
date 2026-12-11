using System.Buffers.Text;
using System.Text;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// The certificate identifier of a renewal information query (RFC 9773 §4.1): two unpadded
/// base64url parts joined by one dot, read as uppercase hex. Over seeded random and mutated
/// identifiers, an accepted one is the one spelling of the certificate it names, and nothing a
/// client sends makes reading it throw. Each finding names its seed and iteration.
/// </summary>
public sealed class RenewalInformationCertificateIdTests
{
    private const int Seed = 1121;
    private const int Iterations = 2000;

    /// <summary>The example of RFC 9773 §4.1.</summary>
    private const string RfcExample = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE";

    [Fact]
    public void The_example_of_RFC_9773_reads_as_the_key_identifier_and_the_serial_number_content_octets()
    {
        Assert.True(RenewalInformationCertificateId.TryParse(RfcExample, out RenewalInformationCertificateId? id));

        Assert.Equal(new RenewalInformationCertificateId("69885B6B87464041E1B37B847BA0AE2CDE01C8D4", "0087654321"), id);
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.")]
    [InlineData(".AIdlQyE")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE.AIdlQyE")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ=.AIdlQyE")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE=")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AId lQyE")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdl+yE")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyF")]
    public void Anything_but_two_unpadded_base64url_parts_joined_by_one_dot_is_refused(string certificateId)
    {
        Assert.False(RenewalInformationCertificateId.TryParse(certificateId, out RenewalInformationCertificateId? id));
        Assert.Null(id);
    }

    [Fact]
    public void An_identifier_longer_than_any_this_ACME_Server_issues_is_refused_before_it_is_decoded()
    {
        string longest = Base64Url.EncodeToString(new byte[63]) + "." + Base64Url.EncodeToString(new byte[32]);

        // Four characters more still decode, so only the length can refuse it.
        string tooLong = longest + "AAAA";

        Assert.Equal(Order.MaximumReplacesLength, longest.Length);
        Assert.True(RenewalInformationCertificateId.TryParse(longest, out _));
        Assert.False(RenewalInformationCertificateId.TryParse(tooLong, out _));
    }

    [Fact]
    public void Every_identifier_built_from_random_octets_reads_back_as_them_and_re_encodes_to_itself()
    {
        Random random = new(Seed);
        MutationFindings findings = new();

        for (int iteration = 0; iteration < Iterations; iteration++)
        {
            // An authority key identifier of SHA-1 or SHA-256 length or anything up to 32 octets,
            // and a serial number of up to the 20 octets RFC 5280 §4.1.2.2 allows.
            byte[] keyIdentifier = new byte[random.Next(1, 33)];
            byte[] serialNumber = new byte[random.Next(1, 21)];
            random.NextBytes(keyIdentifier);
            random.NextBytes(serialNumber);

            string certificateId = Base64Url.EncodeToString(keyIdentifier) + "." + Base64Url.EncodeToString(serialNumber);
            byte[] input = Encoding.ASCII.GetBytes(certificateId);

            findings.Check(new Mutation(Seed, iteration, "random octets", _ => input), input, () =>
                !RenewalInformationCertificateId.TryParse(certificateId, out RenewalInformationCertificateId? id)
                    ? "refused it"
                    : id.IssuerKeyIdentifier != Convert.ToHexString(keyIdentifier) || id.SerialNumber != Convert.ToHexString(serialNumber)
                        ? $"read it as {id}"
                        : ReEncodesToItself(certificateId, id));
        }

        findings.AssertNone(minimum: Iterations);
    }

    [Fact]
    public void A_mutated_identifier_throws_nothing_and_an_accepted_one_re_encodes_to_itself()
    {
        byte[] sample = Encoding.ASCII.GetBytes(RfcExample);
        MutationFindings findings = new();
        int accepted = 0;

        foreach (Mutation mutation in Mutator.Text(RfcExample, Seed, Iterations))
        {
            byte[] mutated = mutation.Apply(sample);

            findings.Check(mutation, mutated, () => ReEncodesToItselfWhenAccepted(Encoding.UTF8.GetString(mutated), ref accepted));
        }

        // Each part respelt the ways RFC 7515 §2 rules out, the other left as it is: all refused.
        string[] parts = RfcExample.Split('.');

        for (int part = 0; part < parts.Length; part++)
        {
            byte[] partSample = Encoding.ASCII.GetBytes(parts[part]);

            foreach (Mutation mutation in Mutator.Base64UrlReencodings(parts[part]))
            {
                string[] respelt = [.. parts];
                respelt[part] = Encoding.ASCII.GetString(mutation.Apply(partSample));
                byte[] mutated = Encoding.ASCII.GetBytes(string.Join('.', respelt));

                findings.Check(mutation, mutated, () =>
                    RenewalInformationCertificateId.TryParse(Encoding.ASCII.GetString(mutated), out _) ? "accepted it" : null);
            }
        }

        findings.AssertNone(minimum: Iterations);
        Assert.InRange(accepted, 1, Iterations - 1);
    }

    private static string? ReEncodesToItselfWhenAccepted(string text, ref int accepted)
    {
        if (!RenewalInformationCertificateId.TryParse(text, out RenewalInformationCertificateId? id))
        {
            return null;
        }

        accepted++;

        return ReEncodesToItself(text, id);
    }

    private static string? ReEncodesToItself(string certificateId, RenewalInformationCertificateId id)
    {
        string again = Base64Url.EncodeToString(Convert.FromHexString(id.IssuerKeyIdentifier))
            + "." + Base64Url.EncodeToString(Convert.FromHexString(id.SerialNumber));

        return string.Equals(again, certificateId, StringComparison.Ordinal)
            ? null
            : $"accepted '{certificateId}' as {id}, which encodes as '{again}'";
    }
}
