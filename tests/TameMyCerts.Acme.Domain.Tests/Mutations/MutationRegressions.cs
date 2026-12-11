using System.Text.Json;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Tests.Fakes;
using TameMyCerts.Acme.Domain.Tests.Issuance;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Domain.Tests.Mutations;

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
    public void A_JWK_member_that_is_not_valid_UTF8_is_refused_rather_than_thrown()
    {
        // JwkMutationTests (Server tests), seed 9124, iteration 23: an ES256 JWK with 0xEA inserted
        // into 'kty'. Reported in #927, fixed by #939. The JSON parser does not check a string's
        // UTF-8 until the string is read.
        byte[] jwk = Convert.FromBase64String("eyJrdHkiOiJF6kMiLCJjcnYiOiJQLTI1NiIsIngiOiJheTQ3clFGbllaZl9jOV80NlpTMFdfdWxVZ1BJWFQzTkl6NjFxSVRIZUxnIiwieSI6Ikl3WmpRbzlNbjZwaldNRzRCZG5pdzdURWdHRl9CQWlianJYdlhXczk2SlEifQ==");
        using var document = JsonDocument.Parse(jwk);

        Assert.False(AccountKey.Parse(document.RootElement).IsValid);
        Assert.False(AccountKey.ParseCertificateKey(document.RootElement).IsValid);
    }

    [Theory]
    // CertificateSigningRequestMutationTests, seed 9115, iteration 21: the RSAPublicKey's INTEGER
    // length turned into a long form that runs past the buffer. Reported in #928, fixed by #940.
    [InlineData("MIICpDCCAYwCAQAwGzEZMBcGA1UEAxMQd3d3LmV4YW1wbGUudGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCgoEBAJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAElrAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMHkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAlba5MCAwEAAaBEMEIGCSqGSIb3DQEJDjE1MDMwMQYDVR0RBCowKIIQd3d3LmV4YW1wbGUudGVzdIIOKi5leGFtcGxlLnRlc3SHBMAAAgowDQYJKoZIhvcNAQELBQADggEBACjEnVwvpGeKWbAzkB3pdtPBb84RCWLOhVEmXqgsO6ftZdfM9VOS810ODVOBGj0uZXvWdZ/ILRVHCD8dqtsmhu+HnBKIbqfBGyCGc4/3yTFIjOT6DAgu3oRttMV5iJUTsMdekdoQBX5eQkQa5T4E/kFUDtwWON6cRC4EZftYEfelf7uM8eU6475VQmCBEKLfNDkEd21a8HAfern8PxzgFzM/QqUPfMIY4whuVg4okaqkXR1sq9Lw6uXJDqfBQfwliWgtF6wsRpJqGtCtdB7b7F5lSt3KDH4GxhEBwKSdMndsOzxBBz7yEWvHfQYt02tQnx7c/XWwmwJYNyd3cuslZx0=", "The CSR's public key is not a well-formed key of its algorithm.")]
    // CertificateSigningRequestMutationTests, seed 9117, iteration 71: the CertificationRequestInfo
    // re-signed after the common name's length was overwritten with 0x22, so the PrintableString
    // runs past its SET. Reported in #928, fixed by #940.
    [InlineData("MIICpDCCAYwCAQAwGzEZMBcGA1UEAxMid3d3LmV4YW1wbGUudGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAElrAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMHkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAlba5MCAwEAAaBEMEIGCSqGSIb3DQEJDjE1MDMwMQYDVR0RBCowKIIQd3d3LmV4YW1wbGUudGVzdIIOKi5leGFtcGxlLnRlc3SHBMAAAgowDQYJKoZIhvcNAQELBQADggEBAIDwLgJHa2K6aO4ZxZcdagFe+NMHsGE030dTKBcZdUdRObmU6kfm5jwG6gb7yq5Jo8wtJEs7XCFKbmkUCaNrOffQEdwhv4YPMnl5ylfsXD6gj90olmbKcnm4SRT7W9/+4qxU+O/3iWN2S85XpwrTCFypYucMOUPtSaVllFhNIGacYKXKKs6UeoCevqU9n5wa4rLbmCUPQxdBC/6n9w7GKN6eGCgbNEhamL1YCqAPuftwc8HlrBHuPYdHwFJg0xSC9B2EQZ8hjbSP+Uncxlw12g5ydDwAGYlWw5mjtxXFU0C1X1zhj9NxygD4WWMEpHk7cUCg5DXMWwU/6pf89x89FqE=", "The CSR's subject is not a well-formed distinguished name.")]
    public void A_CSR_whose_key_or_subject_is_not_DER_is_refused_rather_than_thrown(string base64, string detail)
    {
        CertificateSigningRequestParseResult result = CertificateSigningRequest.Parse(Convert.FromBase64String(base64), new FakeKeyAlgorithmSupport());

        Assert.False(result.IsValid);
        Assert.Equal(detail, result.Detail);
    }

    [Fact]
    public void Regression_seed_111901_iteration_73_an_extension_OID_left_unterminated_throws_nothing_but_the_refusal()
    {
        // DerCertificateMutationTests: the issued certificate with the last octet of the authority
        // key identifier's OBJECT IDENTIFIER overwritten with 0xA0. Reported by #1157, fixed by
        // #1167 (#1155).
        AssertNoFinding(Mutation.Recorded(
            111901,
            73,
            "byte 461 overwritten with 0xA0",
            "MIIDTzCCAjegAwIBAgIDERkBMA0GCSqGSIb3DQEBCwUAMB0xGzAZBgNVBAMTEkNPTlRPU08tSVNTVUlORy1DQTAeFw0yNjAxMDEwMDAwMDBaFw0yNzAxMDEwMDAwMDBaMBsxGTAXBgNVBAMTEHd3dy5leGFtcGxlLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABJawAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADB5AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJW2uTAgMBAAGjgZkwgZYwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR2gBAwwCgYIKwYBBQUHAwEwIQYDVR0RBBowGIIQd3d3LmV4YW1wbGUudGVzdIcEwAACCjAdBgNVHQ4EFgQUSu1Xzift7tQUCbL8vgVTd9OqcH0wHwYDVR0jBBgwFoAUASNFZ4mrze8BI0VniavN7wEjRWcwDQYJKoZIhvcNAQELBQADggEBAIoecTGIXP2eGSQKGekhJwLx0tzD3JF9Pd1Z5BU/wcz866g/wux2rv0sKE3t0PwrAiwsTDUoHd4tuTJbFgNTFIPy6RFu+svta+bVoI0qqPNhD3g2E6SEAKS30wc8lej5GkcHnWl24TpVobEhLk/nf2HtdcFjIeuTMCJUf135kKX83mC6iLOT86gMdLdd/Q+nT2ZrW/UMmHFypmq18qNfsg1xfNuNc1mADAV9A/EzT9lP8Q3rc0x/CTCOwdyUt13RPf2pE963g9SVvdSXPiSN9H+5/263qDyDUnInIAMpdoDQxM+qzvlHsx167ESrYSJ4WEiSeihGu4TdwI5vedIJ8b4="));
    }

    [Fact]
    public void Regression_seed_111904_iteration_178_an_extension_OID_running_into_the_next_field_throws_nothing_but_the_refusal()
    {
        // DerCertificateMutationTests: the issued certificate's TBSCertificate re-signed after the
        // length of an extension's OBJECT IDENTIFIER was doubled. Reported by #1157, fixed by
        // #1167 (#1155).
        AssertNoFinding(Mutation.Recorded(
            111904,
            178,
            "TBSCertificate re-signed after: length of the TLV at offset 437 (3) set to twice the content: 06",
            "MIIDTzCCAjegAwIBAgIDERkBMA0GCSqGSIb3DQEBCwUAMB0xGzAZBgNVBAMTEkNPTlRPU08tSVNTVUlORy1DQTAeFw0yNjAxMDEwMDAwMDBaFw0yNzAxMDEwMDAwMDBaMBsxGTAXBgNVBAMTEHd3dy5leGFtcGxlLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABJawAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADB5AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJW2uTAgMBAAGjgZkwgZYwDAYDVR0TAQH/BAIwADAOBgZVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwIQYDVR0RBBowGIIQd3d3LmV4YW1wbGUudGVzdIcEwAACCjAdBgNVHQ4EFgQUSu1Xzift7tQUCbL8vgVTd9OqcH0wHwYDVR0jBBgwFoAUASNFZ4mrze8BI0VniavN7wEjRWcwDQYJKoZIhvcNAQELBQADggEBAIaGbs+twHGk8BepP7pMTdkwxeiUOzjGtry3vmTzIxJ7mIWwCMqyqSJGekCNVIeyRDx8N5m4OSmOfNmv8/zSkP/1H/BscuY0TYXbwFsgjQ+txxmOQ12ulLFy3SOYlNTWnoREIUTl5jB6QB0Y/8/qoYOb877v0El+o3jZ7wjKmSXtS8tu9XH0yJ23F28QEKJEk7ZkWfaObg+A0LBoC4PFZtm5Tp/VpHSA/+jH/08fv7Q0XX6YHM8RgDy6isWHJACHMfBvjKkCzgNgb8kw0axrx0xSmHfA9JfNdbe3d8xSwU5+1YtNQVgrkXvR+TDhN8XGVONMXMDTkOkvkA7UuDGf/vo="));
    }

    [Theory]
    // KeyShapeMutationTests, seed 112101: the leading 0x00 octet of the 2048-bit sample's modulus
    // overwritten with 0x20 (iteration 420) or with bit 1 flipped (iteration 483), which makes a
    // modulus of 2054 or 2050 bits that RSA.KeySize rounds up to 2056. A key's size is its
    // modulus's bit length, as KeyShape reads it; the suite's reference read RSA.KeySize. Reported
    // and fixed by #1176.
    [InlineData(420, "byte 32 overwritten with 0x20", "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEgkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAASWsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAweQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACVtrkwIDAQAB", 2054)]
    [InlineData(483, "bit 1 of byte 32 flipped", "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQECkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAASWsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAweQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACVtrkwIDAQAB", 2050)]
    public void Regression_seed_112101_an_RSA_modulus_that_is_no_whole_number_of_octets_is_read_at_its_bit_length(int iteration, string kind, string base64, int bits)
    {
        var mutation = Mutation.Recorded(112101, iteration, kind, base64);

        AssertNoFinding(mutation, KeyShapeMutationTests.Judge);
        Assert.Equal(bits, KeyShape.Of(mutation.Apply([])).RsaKeySize);
    }

    [Fact]
    public void Regression_seed_112181_iteration_19560_an_ML_DSA_key_of_the_wrong_size_is_one_the_platform_cannot_import()
    {
        // KeyShapeMutationTests, ML-DSA-65: bit 0 of the identifier's last octet flipped, which
        // names ML-DSA-87 for the 1952 bytes of an ML-DSA-65 key. The platform refuses a key not of
        // its parameter set's size with ArgumentException, which the suite's reference let escape.
        // Reported and fixed by #1190.
        var mutation = Mutation.Recorded(
            112181,
            19560,
            "bit 0 of byte 16 flipped",
            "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");
        byte[] mutated = mutation.Apply([]);

        AssertNoFinding(mutation, KeyShapeMutationTests.Judge);
        Assert.Null(ReferenceKeyShape.Of(mutated));

        // KeyShape reads the identifier, as it reads every ML-DSA key; CertificateSigningRequest
        // refuses a key the platform cannot import when it verifies the signature.
        Assert.Equal(KeyAlgorithm.MlDsa87, KeyShape.Of(mutated).Algorithm);
    }

    [Fact]
    public void Regression_seed_112101_iteration_19590_an_RSA_modulus_that_is_a_negative_INTEGER_is_not_matched()
    {
        // KeyShapeMutationTests, RSA: bit 7 of the modulus's leading 0x00 octet flipped, which
        // makes the modulus a negative INTEGER. KeyShape reads its signed bit length (2055), the
        // platform its octets as unsigned (2056); neither size is ever matched, because
        // CertificateSigningRequest.Parse refuses a modulus that is not positive before any
        // template is matched. The suite's judge compared the sizes. Reported and fixed by #1191.
        var mutation = Mutation.Recorded(
            112101,
            19590,
            "bit 7 of byte 32 flipped",
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQGAkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAASWsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAweQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACVtrkwIDAQAB");
        byte[] mutated = mutation.Apply([]);

        AssertNoFinding(mutation, KeyShapeMutationTests.Judge);
        Assert.Equal(2055, KeyShape.Of(mutated).RsaKeySize);
        Assert.Equal((KeyAlgorithm.Rsa, 2056), ReferenceKeyShape.Of(mutated));
    }

    private static void AssertNoFinding(Mutation mutation) =>
        AssertNoFinding(mutation, mutated => DerCertificateMutationTests.LoadAndJudge(mutated, out _));

    private static void AssertNoFinding(Mutation mutation, Func<byte[], string?> judge)
    {
        MutationFindings findings = new();
        byte[] mutated = mutation.Apply([]);

        findings.Check(mutation, mutated, () => judge(mutated));

        findings.AssertNone(minimum: 1);
    }
}
