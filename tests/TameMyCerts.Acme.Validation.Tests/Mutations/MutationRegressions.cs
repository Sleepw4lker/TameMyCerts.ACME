using DnsClient;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Tests;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The regression entries of this project's mutation suites: every input a seeded run reported as
/// a finding, kept after its fix so that the defect cannot come back unseen. Each entry holds the
/// mutated bytes as the failure message gave them, in base64, with the suite, seed, iteration and
/// kind that produced them and the issue that fixed the defect, and asserts what the fix
/// established; where the suite has a judge, the entry asks it, as the seeded run did.
/// <c>docs/contributing.md</c> ("The test tiers") says how a finding becomes an entry here.
/// </summary>
public sealed class MutationRegressions
{
    [Fact]
    public void A_label_running_past_the_end_of_the_answer_is_refused_as_unreadable()
    {
        // AuthoritativeDnsMessageMutationTests, seed 11283, iteration 298: the length of the
        // question's label "www" of the A sample raised from 3 to 127. Reported by #1152, fixed by
        // #1162 (#1150).
        var mutation = Mutation.Recorded(
            11283,
            298,
            "label length at offset 28 (3) set to 127",
            "vu+EAAABAAIAAAAAD19hY21lLWNoYWxsZW5nZX93d3cHZXhhbXBsZQR0ZXN0AAAQAAEEaG9zdMAgAAEAAQAAADwABMAAAjXAMgABAAEAAAA8AATGM2QH");
        byte[] sample = DnsMessages.Sample("A").Message;
        byte[] mutated = mutation.Apply(sample);

        Exception? thrown = Record.Exception(() => AuthoritativeDnsMessage.Answer(mutated, DnsMessages.Id));

        // The input is still the one reported: the sample with that one length octet changed.
        Assert.Equal(3, sample[28]);
        Assert.Equal(Convert.ToHexString([.. sample[..28], 127, .. sample[29..]]), Convert.ToHexString(mutated));
        Assert.True(
            thrown is DnsResponseParseException or DnsQueryException { Failure: DnsQueryFailure.Unreadable },
            $"{thrown?.GetType().FullName ?? "no exception"}: {thrown?.Message}");
    }

    [Theory]
    // ValidationCertificateMutationTests, seed 111911, iteration 142: the Validation Certificate for
    // the dNSName with an extension's OBJECT IDENTIFIER left unterminated. Reported by #1157,
    // fixed by #1167 (#1155).
    [InlineData(IdentifierType.Dns, "www.example.test", 111911, 142, "byte 466 overwritten with 0x80", "MIIDETCCAfmgAwIBAgIDERkCMA0GCSqGSIb3DQEBCwUAMCExHzAdBgNVBAMTFmFjbWUtdGxzLTAxIHZhbGlkYXRpb24wHhcNMjYwMTAxMDAwMDAwWhcNMjYwMTA4MDAwMDAwWjAhMR8wHQYDVQQDExZhY21lLXRscy0wMSB2YWxpZGF0aW9uMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAASWsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAweQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACVtrkwIDAQABo1IwUDAbBgNVHREEFDASghB3d3cuZXhhbXBsZS50ZXN0MDEGCIAGAQUFBwEfAQH/BCIEIExOtlp6akdtSz0Y6xk7y5loisjKHCnp6In4JQPvH5QMMA0GCSqGSIb3DQEBCwUAA4IBAQAHwJ+xjjtSqu66AhkQnOIOK9LSD3HqWeb0k4qB0nqCIxHO4s31VZnjMG1Q/4tKFV3+edMOf4U92WVhhDLF3kOM1Z7HwuwKBXFvx2Rbi07sjd+H5BX6lyDWf13vsysZGozHIkKRjjIdqx/m9LFhkxjHmxbRV01icA9GcnBUhvtYd++UVIITT3UB3YirsRpiJtDGMIopeLwXT3wun3PdfE8Vfstd26VlLVuZye9G9oQuuIQcvqKRf7fSq/I8pqSEO7zf+Wnh8znEBXl/RNX7jTmVOK45yWcDDratnxJIaBspbt1M9vlzzhMnOA4F5mjBRDkgjnFY6GR6MsyhRESFEJfi")]
    // The same, seed 111921, iteration 83, for the iPAddress.
    [InlineData(IdentifierType.Ip, "192.0.2.10", 111921, 83, "byte 439 overwritten with 0xA0", "MIIDBTCCAe2gAwIBAgIDERkCMA0GCSqGSIb3DQEBCwUAMCExHzAdBgNVBAMTFmFjbWUtdGxzLTAxIHZhbGlkYXRpb24wHhcNMjYwMTAxMDAwMDAwWhcNMjYwMTA4MDAwMDAwWjAhMR8wHQYDVQQDExZhY21lLXRscy0wMSB2YWxpZGF0aW9uMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAASWsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAweQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACVtrkwIDAQABo0YwRDAPBgNVHaAECDAGhwTAAAIKMDEGCCsGAQUFBwEfAQH/BCIEIExOtlp6akdtSz0Y6xk7y5loisjKHCnp6In4JQPvH5QMMA0GCSqGSIb3DQEBCwUAA4IBAQCO1zaOk5KwQfd0PAUhTZU9n+KscLLBRIY1NOpD65zoj17hdRXF0iKr9LgpiJfBC0TUBPvsdXlMj35JQ4izMa3JdErnewrggD2gYv2pU+HNPQeUb24Q/ltLZCXzb2X0YbqEPU6rLefiLjpMrjAO5FqzA4IkzHELk8wrahxgCe7KKRfYPt7SVPB0Hp64kSp8ryx29J0bwuLlwqxZ4QE4Kot+hNQDufGH3L8vpl94mRBh1WGC/uIkHpS+WYBwR6uYD7tFZExdCoEhapu6LmtPDxqr6NAaCkRdFxfRihbYXHWbt8BM9nnvTk4YF/gZOkgARw8AwbA3kPW3YLk1dr9AnyG/")]
    public async Task Regression_an_extension_OID_left_unterminated_is_refused_as_a_certificate_that_cannot_be_read(
        IdentifierType type,
        string value,
        int seed,
        int iteration,
        string kind,
        string base64)
    {
        Identifier identifier = new(type, value);
        var mutation = Mutation.Recorded(seed, iteration, kind, base64);
        byte[] mutated = mutation.Apply([]);
        MutationFindings findings = new();

        await findings.CheckAsync(mutation, mutated, async () => (await ValidationCertificateMutationTests.ValidateAndJudgeAsync(identifier, mutated)).Violation);

        findings.AssertNone(minimum: 1);

        ChallengeValidationOutcome outcome = await ValidationCertificateMutationTests.ValidateAsync(identifier, mutated);
        Assert.False(outcome.Succeeded);
        Assert.Equal(ValidationCertificateMutationTests.Tls, outcome.Error.Type);
        Assert.EndsWith("presented a certificate that cannot be read.", outcome.Error.Detail, StringComparison.Ordinal);
    }
}
