using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Tests.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Accounts;

/// <summary>
/// The thumbprint is what keys an Account, so it is asserted against values computed here by
/// hand, never against what the code under test produced a moment earlier. A round trip cannot
/// tell a right canonicalisation from a consistently wrong one.
/// </summary>
public sealed class AccountKeyTests
{
    // RFC 7638 §3.1, with the thumbprint the RFC prints for it.
    private const string Rfc7638ExampleModulus =
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

    // A throwaway RSA-8192 public key (e = 65537) and a PKCS#1 v1.5 SHA-256 signature by its private key over the
    // ASCII octets of "protected.payload". Made once with a scratch program calling RSA.Create(8192), SignData and
    // ExportParameters(false); the private key was discarded, so generating a 8192-bit key never costs test time.
    private const string Rsa8192Modulus =
        "4GzSTY9rBbvird25osVfi7JwlZPwrmzQGHEYhmrxoJ9w7I8ejLw9Jgh8gz-vqGBxQU3e9uQ8KdKckLqkILLeXGCHmCwnJElDX0CSpWCVPFEo6CNXU-Q4WDplyKRO91uPBkKhUNtFYVQB-cxjGBuiALzGxuqNMrQJoJzVzZZKc5sTxdQap0e3AI6uLDR0x4RYSaDW-XqzRBUJ16f2zjww6oR6cnNjV9WbB6W5tKsoVk5yqSywkfCogt6forMHoAYz9qS7gjlsYcxYog263a1keHilWiZhzdMwDZQjMICA4J0hJjP6bKA1Pn1ClUkWg9-GZCpBq_l9xMkL-9Ibv4YkeX6NsrZpO8yuvWrY4u-zXf0xcGCYrb0-9-xYxHC6B9kJDrFQzNOW39BBuLsbgCcupJmn9I1o3Mc5eaGDIkxTJuoJCBRhOJtdcMPNu3neyntK5u59hyBjGwpAcNaQf3y7z2-7dCEC3u4EKsWKl0_l1whWCatFeF4oOyVpsghAvc4ZxkDI0ueBFnxwXiu0Aneykr3uyyE5zjP3sOADE9IyBoGJzTWM3HJyxAzzTORpOKEaKY9Ls9t6HFP1PpsUNqhMVswV6Z5mwA5DM7WI246o_jkiuvrVyvuGgXIqNqqlF8F7ff1vi-RcyIoSM-l3gpUuiE4cCZXJRI6apZz9o1OnWVhrxrUL8GKe5NWlByxbl1MiGrKjzljDdaP29YbR8ht2E-SQhVBGstLL9sK2Zde_AxoYXUiDu2Sp7vEFusUNbYvV8Y9gLrxvXG3OsCoRITkQ_cIQD-FFBerIBaFWUHlUSH56-JI4XvKr5oH89vUm1bJb7uj83OIebXAN_sIXnm15gYOw8YO4Vd0YGSu_Dc1rvTJo3-y8d1UwDE9PgieFHzZJGGxUnKSetX8VDFbHJN0BPH4c70P8lkLyynf-jlR_aygZRmF7O1kSx4qK9ThXT9FM32sU8LRszXiHdUwoyuAf5s8jxb2ib-4LpU5O_mo1HGha0puerVdeS_oBSYQ7D6yp7jctKVSfUmvPaqGVOl0A4_4pTdWpurZv6Xylzu9HuHlTG_91TESpN29tep5z0C6ILHdiOiEOiGIXNVy54h69RqN2T-GkXH_MfTLEuRojmdTXYZ5zUpGrC7iwBPJt5PCrye4szZDgn0kJokm-Yphc_qJfLfy6d2lgX8uLlYMxqhHJG1CMNaELS133KqPMtcNbtgAseXpE0VFMepQakk7KiVhZS-b8W220y8RpaltYSmiYfOcMuNpMcvlhb453T55qIsYg58RayUKNDjP3XnHBKiTjtDxhJm2Z2ErASk4z70WDddJxneuGh2ulv620cMmpZJlIP-INBV5gA2Vs5Czs7Q";

    private const string Rsa8192Exponent = "AQAB";

    private const string Rsa8192Signature =
        "YyTFmXoSjmWky3wT6YMLMWgWdTA_EdO2ZRjJVinbunPoLLfhUuIWMBhOFQYRatycAa0OGDHwgRj9QPUOvHHxW8rx2EQ6ZzjcfOmYzYREEYp-vQnBPPEV6C34Ue_fVLZYK43VjiPVZ3U3sCLvyBVAiHn56XUYly6YrOcTXleiVBSPbxNLYQXXwZfdGtaGcd5OqCnYjz5iAGbW-ibMvk-wXnlEKKVF_Tig22YZVuDv-qxd-8DXRMziYu4T_2hx67Rh5y0N7MP7bsQdnTzznP0VyrASqwh0PuhwER_plndi3HBkD081HR_uMJgn7AUjs1B6BE_cxN0O2H_fPPjX34pn1SvxM2VLgJQ8x2p15V7oHr3uNq-2f2Xe6chMGC0R73rI3Vo4BXUn9zKMw_AlF9xFxZ6pyw3xNIvQuCkHggsb1iStMJ7BdVZlqdWzTEeeB2-A0vcsVFV-VFzWfe__nsIbkOAu4nYz3lPWoObQAgiLwWtqZMAVXErPakbPfceoXM1Bed_usgbym4oLbYdDszuxl0I4AjWK3lR2iJpIYiy9PO3l2xKd6QzDEYMRHd5EmknIUXi4cX3m0RvFFZEw896akQ9bhIIhpT0YaMFHlLuwzgQeiskGdM3cNsJz0GBNNfJoW0-WgDs0qZQ_mimaPPAAPJdXfj6T6HAPCFHHUJzfEniI2b7ZKeAjmJe-ewaSp6O-Xc1QjzWHsZsSi3HpMssurHSyBZzgBxkNKQ6vUairOhcsqxLAtHZxeMLldgqqCkwDQfAQ9QpYNBGxtTVPA6yQgyU8ZfBCG4_t240LGnOR0IcMdzStJ489IO2pXDmJjQQxMqw9C3w17kzXuc0Rk9Smh5vm518GLuIJ2iwFvJjCibd4M2DJ4fx5AI-SUpYFJIjE-j_8irKCJZcEbBsefWpLe4NApkTedcCDOKHBhXywnvGcmb68762rWH_orRlaIlwkhYGntYOnXNb1DGQgKJUix_Adfx_rENm3p6CQpMIXo-NQB2K60oe4OzMk4cynUJ8iHQ91SWZQjmOMBzbVmkaShV6ET66kRb4ipkxKnMnjolR2FLJaA-Pgd5O4t1EG-kK2aZ1DOmqQDlg9kXltteAcFls18h0dYz8my8CPQ6YJVKFnNP8jjYd5qkhgPMkpT7yp1-1mu1uMnfJDElsMUG5HvEZ2dpTr4yZW7Wksrpg9vJREYCsT8_pyiF1PoEewcNjWbWDPjdO-OUUh1G38GMBhioMkehY161mJ1LpGHeN_d_yx8Mym0ZpKympi30XIQ_kuJl9C2ZfSx0kcMccC8d6TbKWlHuWglEtGgfyh8-3FVoIla0bflbWDdauzI5WVmpHstOeXQ_o1wgpeoc4jYJfPZA";

    private const string Rfc7638ExampleThumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    // Keys crafted so that one coordinate begins with a zero octet. Half of all P-521 keys do,
    // roughly one P-256 key in 256 does, and the difference between right and wrong is invisible
    // for every other key.
    private const string P256XLeadingZeroX = "AC0RKERZxcSV0F6OAgGnoFCFjwj1tM9q9qY1QuiaRV0";
    private const string P256XLeadingZeroY = "b6FPmYx7PBP5lqJN9bMMYkZtHBYDGzhigqEYQMZuFAA";
    private const string P256XLeadingZeroD = "h4rfzNmxKy1rTPV5WnuZpl0Ji0FlxLFToJ7exD2NTPk";

    // Thumbprints of the crafted keys, computed outside this test suite from the canonical JWK
    // with the full-length coordinate, so that the assertion does not lean on the code under test.
    private const string P256XLeadingZeroThumbprint = "RawOYJOJl-q8_lVbU5g2ksl8sAMjCY-ad0nyo50xiFQ";
    private const string P256YLeadingZeroThumbprint = "W-nIfBYBbYBxTdgL4CldSR4-ocBLnlG0PYVnlSBvS5c";
    private const string P384XLeadingZeroThumbprint = "95-4vM3laXeFH6l8AShZ4pOmbSc3gSzuXiaT28WtaQE";
    private const string P521XLeadingZeroThumbprint = "TlYBgdjXEn7iqoB0yTsKOkoBIsbH6O2YGK8N__OXpYk";

    private const string P256YLeadingZeroX = "dsAA69Y5g1r7thhZHpCrNaube4d1eavhPeMpcdGr6kc";
    private const string P256YLeadingZeroY = "AEiUUmjERkZE1XvxcAaKNnLUo_ZbqJtfgpZvLEtqFBM";

    private const string P384XLeadingZeroX = "ADK-EK_ZJ4a84nN_ItrFNXEr2iUZfMVhpQmdftoiXNSkg4WoSmZv7J9f76v54uhe";
    private const string P384XLeadingZeroY = "Uv-XGx9fKyWYG14WfuaJKIOgedy222bLpZ3JpR0ZPj8BsWf9hb3kmwozSfwR0kAM";
    private const string P384XLeadingZeroD = "jz7gmcJEl-K8VYCUAiIkl0MpBJ_fhAB9UqxPmgSoJ225LBlgblrP3nyHNGo1aKDl";

    private const string P521XLeadingZeroX = "ACJLrKVOefFbeYuxm7BykgAJy1uX9GkhUADQTXkTSVvn_SLa7RzDf16ivsLqdRkN2Ypk__Wbjp5vJ29mNlrAdiA8";
    private const string P521XLeadingZeroY = "AdXdJuICWD3KTgFJglBkikCgyPtWAQIqf4wbV96HqzGui_WuDYK2XQAMMIRMc7hPBhwVKFx4qVrM5fVudW4wSUy8";
    private const string P521XLeadingZeroD = "AP3t-Qw3rs442nvsqQGBBTtlLvD7bOl91quf3Y_yZKf3flRyPGUKcFzUT4pwxzvpY4JeflYEfsBRY9lPO0pRZCXA";

    private static string ExpectedThumbprint(string canonicalJwk) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJwk)));

    private static AccountKeyParseResult Parse(string jwk)
    {
        using var document = JsonDocument.Parse(jwk);

        return AccountKey.Parse(document.RootElement);
    }

    private static AccountKeyParseResult ParseCertificateKey(string jwk)
    {
        using var document = JsonDocument.Parse(jwk);

        return AccountKey.ParseCertificateKey(document.RootElement);
    }

    [Fact]
    public void A_certificate_key_may_be_an_RSA_key_smaller_than_an_Account_key_may_be_and_still_verifies()
    {
        using var signer = RSA.Create(1024);
        RSAParameters parameters = signer.ExportParameters(includePrivateParameters: false);
        string jwk = RsaJwk(
            Base64Url.EncodeToString(parameters.Modulus!),
            Base64Url.EncodeToString(parameters.Exponent!));
        byte[] input = Encoding.ASCII.GetBytes("protected.payload");

        AccountKeyParseResult asCertificateKey = ParseCertificateKey(jwk);
        AccountKeyParseResult asAccountKey = Parse(jwk);

        Assert.True(asCertificateKey.IsValid, asCertificateKey.Failure);
        Assert.True(asCertificateKey.Key.Verify(input, signer.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)));
        Assert.False(asAccountKey.IsValid);
        Assert.Equal("RSA keys must be at least 2048 bits.", asAccountKey.Failure);
    }

    [Fact]
    public void A_certificate_key_below_what_an_RS256_signature_fits_in_is_refused()
    {
        // 63 octets: a SHA-256 DigestInfo and the PKCS#1 v1.5 padding need 62, and 512 bits is the floor.
        string modulus = Base64Url.EncodeToString(new byte[] { 0x80 }.Concat(new byte[62]).ToArray());

        AccountKeyParseResult result = ParseCertificateKey(RsaJwk(modulus, "AQAB"));

        Assert.False(result.IsValid);
        Assert.Equal("RSA keys must be at least 512 bits.", result.Failure);
    }

    [Theory]
    [InlineData(2040, false)]
    [InlineData(2041, false)]
    [InlineData(2047, false)]
    [InlineData(2048, true)]
    public void The_Account_key_floor_counts_the_modulus_in_bits_not_octets(int bits, bool accepted)
    {
        // 2041 to 2047 bits take 256 octets, as many as 2048 bits do.
        byte[] modulus = WeakRsaKeys.ModulusOfBits(bits);
        Assert.Equal(bits, (int)new BigInteger(modulus, isUnsigned: true, isBigEndian: true).GetBitLength());

        AccountKeyParseResult result = Parse(WeakRsaKeys.Jwk(modulus));

        Assert.Equal(accepted, result.IsValid);
        Assert.Equal(accepted ? null : "RSA keys must be at least 2048 bits.", result.Failure);
    }

    [Theory]
    [InlineData(511, false)]
    [InlineData(512, true)]
    public void The_certificate_key_floor_counts_the_modulus_in_bits_not_octets(int bits, bool accepted)
    {
        // 505 to 511 bits take 64 octets, as many as 512 bits do.
        byte[] modulus = WeakRsaKeys.ModulusOfBits(bits);
        Assert.Equal(bits, (int)new BigInteger(modulus, isUnsigned: true, isBigEndian: true).GetBitLength());

        AccountKeyParseResult result = ParseCertificateKey(WeakRsaKeys.Jwk(modulus));

        Assert.Equal(accepted, result.IsValid);
        Assert.Equal(accepted ? null : "RSA keys must be at least 512 bits.", result.Failure);
    }

    private const string FermatDetail =
        "The Account key's modulus has two prime factors close enough together to be found by Fermat's method; generate a new key.";

    [Fact]
    public void An_Account_key_whose_two_primes_are_close_together_is_refused_but_a_certificate_key_is_not()
    {
        string jwk = WeakRsaKeys.Jwk(WeakRsaKeys.FermatWeak());

        AccountKeyParseResult asAccountKey = Parse(jwk);
        AccountKeyParseResult asCertificateKey = ParseCertificateKey(jwk);

        Assert.False(asAccountKey.IsValid);
        Assert.Equal(FermatDetail, asAccountKey.Failure);
        Assert.True(asCertificateKey.IsValid, asCertificateKey.Failure);
    }

    [Fact]
    public void An_Account_key_already_stored_is_not_checked_again()
    {
        // FromCanonicalJwk runs on every request signed by kid; the check ran when the key registered.
        string canonical = $$"""{"e":"AQAB","kty":"RSA","n":"{{Base64Url.EncodeToString(WeakRsaKeys.FermatWeak().Modulus!)}}"}""";

        Assert.Equal(canonical, AccountKey.FromCanonicalJwk(canonical).CanonicalJwk);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(751)]
    public void An_Account_key_with_a_small_prime_factor_is_refused_but_a_certificate_key_is_not(int prime)
    {
        string jwk = WeakRsaKeys.Jwk(WeakRsaKeys.ModulusWithFactor(prime));

        AccountKeyParseResult asAccountKey = Parse(jwk);

        Assert.False(asAccountKey.IsValid);
        Assert.Equal($"The Account key's modulus has the small prime factor {prime}; generate a new key.", asAccountKey.Failure);
        Assert.True(ParseCertificateKey(jwk).IsValid);
    }

    [Fact]
    public void An_Account_key_from_a_generator_with_the_ROCA_flaw_is_refused_but_a_certificate_key_is_not()
    {
        string jwk = WeakRsaKeys.Jwk(WeakRsaKeys.RocaWeak());

        AccountKeyParseResult asAccountKey = Parse(jwk);

        Assert.False(asAccountKey.IsValid);
        Assert.Equal(
            "The Account key's modulus has the structure of a key from a generator with the ROCA flaw (CVE-2017-15361), which can be factored; generate a new key.",
            asAccountKey.Failure);
        Assert.True(ParseCertificateKey(jwk).IsValid);
    }

    [Fact]
    public void An_RSA_key_is_the_key_of_a_certificate_however_the_certificate_encodes_its_algorithm_identifier()
    {
        // A certificate may carry rsaEncryption without the NULL parameters; the key is the same.
        using var rsa = RSA.Create(2048);
        using var other = RSA.Create(2048);
        AccountKey key = ParseCertificateKey(RsaJwk(Base64Url.EncodeToString(rsa.ExportParameters(false).Modulus!))).Key!;

        Assert.True(key.IsKeyOf(new PublicKey(rsa)));
        Assert.True(key.IsKeyOf(TestPki.RsaKeyWithoutNullParameters(rsa)));
        Assert.False(key.IsKeyOf(TestPki.RsaKeyWithoutNullParameters(other)));
    }

    [Fact]
    public void Platform_generated_RSA_keys_are_never_refused()
    {
        // A false positive would lock a client with an ordinary key out of the ACME Server.
        // A small batch is enough, because this is not a statistical rate. FIPS 186 requires
        // |p - q| > 2^(n/2 - 100) for the primes of a modulus n, so Fermat's method cannot fire on a
        // platform key, and no prime below 752 divides such an n. What the test guards against is a
        // mistake in our code that refuses ordinary keys, and a handful of keys per size shows that.
        // Key generation is what takes the time, so it runs on every core.
        ConcurrentBag<string> refused = [];

        Parallel.For(0, 24, i =>
        {
            using var rsa = RSA.Create(i < 20 ? 2048 : i < 22 ? 3072 : 4096);
            AccountKeyParseResult result = Parse(RsaJwk(Base64Url.EncodeToString(rsa.ExportParameters(false).Modulus!)));

            if (!result.IsValid)
            {
                refused.Add(result.Failure);
            }
        });

        Assert.Empty(refused);
    }

    private static AccountKey Key(string jwk)
    {
        AccountKeyParseResult result = Parse(jwk);

        Assert.True(result.IsValid, result.Failure);

        return result.Key;
    }

    /// <summary>
    /// RFC 7515 §2 and RFC 8555 §6.1: no trailing '=' and no white space, which the platform's
    /// base64url decoder would otherwise skip. Each coordinate is 43 characters, which one '='
    /// pads; the RFC 7638 modulus is 342, which two do.
    /// </summary>
    [Theory]
    [InlineData("x", "=")]
    [InlineData("y", "\n")]
    [InlineData("x", " ")]
    public void An_EC_coordinate_with_padding_or_white_space_is_refused(string member, string appended)
    {
        JsonObject jwk = JsonNode.Parse(EcJwk("P-256", P256YLeadingZeroX, P256YLeadingZeroY))!.AsObject();
        jwk[member] = jwk[member]!.GetValue<string>() + appended;

        AccountKeyParseResult result = Parse(jwk.ToJsonString());

        Assert.False(result.IsValid);
        Assert.Equal("An EC JWK needs base64url 'x' and 'y' members.", result.Failure);
    }

    [Theory]
    [InlineData("n", "==")]
    [InlineData("n", "\r\n")]
    [InlineData("e", "\t")]
    public void An_RSA_member_with_padding_or_white_space_is_refused(string member, string appended)
    {
        JsonObject jwk = JsonNode.Parse(RsaJwk(Rfc7638ExampleModulus))!.AsObject();
        jwk[member] = jwk[member]!.GetValue<string>() + appended;

        AccountKeyParseResult result = Parse(jwk.ToJsonString());

        Assert.False(result.IsValid);
        Assert.Equal("An RSA JWK needs base64url 'n' and 'e' members.", result.Failure);
    }

    /// <summary>
    /// RFC 7515 §4.1.3: a JWS header's 'jwk' is the public key. RFC 7518 §6.3.2 and §6.2.2 name
    /// the private members of each key type; a JWK carrying one has disclosed its key.
    /// </summary>
    [Theory]
    [InlineData("RSA", "d")]
    [InlineData("RSA", "p")]
    [InlineData("RSA", "q")]
    [InlineData("RSA", "dp")]
    [InlineData("RSA", "dq")]
    [InlineData("RSA", "qi")]
    [InlineData("RSA", "oth")]
    [InlineData("EC", "d")]
    public void An_Account_key_whose_JWK_carries_a_private_key_member_is_refused(string keyType, string member)
    {
        JsonObject jwk = JsonNode.Parse(
            keyType is "RSA" ? RsaJwk(Rfc7638ExampleModulus) : EcJwk("P-256", P256XLeadingZeroX, P256XLeadingZeroY))!.AsObject();
        jwk[member] = member is "oth" ? new JsonArray() : P256XLeadingZeroD;

        AccountKeyParseResult result = Parse(jwk.ToJsonString());

        Assert.False(result.IsValid);
        Assert.True(result.DisclosesPrivateKey);
        Assert.Equal(
            $"The JWK carries the private key member '{member}'; send the public key alone, and generate a new key, since this one has been disclosed.",
            result.Failure);
    }

    [Theory]
    [InlineData("EC", "p", "a member RFC 7518 defines for RSA keys only")]
    [InlineData("EC", "qi", "a member RFC 7518 defines for RSA keys only")]
    [InlineData("RSA", "x", "a member RFC 7518 defines for EC keys only")]
    public void An_Account_key_whose_JWK_carries_a_member_that_is_private_only_for_another_key_type_is_accepted(string keyType, string member, string reason)
    {
        // RFC 7517 §4: a member the key type does not define is ignored; it discloses nothing.
        JsonObject jwk = JsonNode.Parse(
            keyType is "RSA" ? RsaJwk(Rfc7638ExampleModulus) : EcJwk("P-256", P256XLeadingZeroX, P256XLeadingZeroY))!.AsObject();
        jwk[member] = P256XLeadingZeroD;

        AccountKeyParseResult result = Parse(jwk.ToJsonString());

        Assert.True(result.IsValid, reason);
        Assert.False(result.DisclosesPrivateKey);
    }

    [Fact]
    public void An_Account_key_whose_private_key_member_is_null_carries_no_private_key_and_is_accepted()
    {
        AccountKeyParseResult result = Parse(
            $$"""{"kty":"EC","crv":"P-256","x":"{{P256XLeadingZeroX}}","y":"{{P256XLeadingZeroY}}","d":null}""");

        Assert.True(result.IsValid, result.Failure);
    }

    [Fact]
    public void A_certificate_key_whose_JWK_carries_its_private_key_still_revokes()
    {
        // A revocation registers nothing, and a disclosed key is the one most in need of revoking;
        // refusing it would leave the certificate valid for whoever else now holds the key.
        AccountKeyParseResult result = ParseCertificateKey(
            $$"""{"kty":"EC","crv":"P-256","x":"{{P256XLeadingZeroX}}","y":"{{P256XLeadingZeroY}}","d":"{{P256XLeadingZeroD}}"}""");

        Assert.True(result.IsValid, result.Failure);
        Assert.False(result.DisclosesPrivateKey);
    }

    [Fact]
    public void A_JWK_refused_for_another_reason_does_not_claim_to_disclose_a_private_key()
    {
        AccountKeyParseResult result = Parse("""{"kty":"OKP","crv":"Ed25519","x":"AQAB","d":"AQAB"}""");

        Assert.False(result.IsValid);
        Assert.False(result.DisclosesPrivateKey);
    }

    private static string EcJwk(string curve, string x, string y) =>
        $$"""{"kty":"EC","crv":"{{curve}}","x":"{{x}}","y":"{{y}}"}""";

    private static string RsaJwk(string n, string e = "AQAB") =>
        $$"""{"kty":"RSA","n":"{{n}}","e":"{{e}}"}""";

    /// <summary>The same coordinate with its leading zero octet dropped, as a client treating it as an integer would send it.</summary>
    private static string Stripped(string coordinate)
    {
        byte[] bytes = Base64Url.DecodeFromChars(coordinate);

        Assert.Equal(0, bytes[0]);

        return Base64Url.EncodeToString(bytes.AsSpan(1));
    }

    private static string WithExtraLeadingZero(string value) => WithLeadingZeros(value, 1);

    private static string WithLeadingZeros(string value, int zeros) =>
        Base64Url.EncodeToString([.. new byte[zeros], .. Base64Url.DecodeFromChars(value)]);

    /// <summary>The JWK's bytes with <paramref name="inserted"/> written at the start of one member's string value, as they are.</summary>
    private static byte[] WithInsertedIntoMember(string jwk, string member, byte[] inserted)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(jwk);
        int at = jwk.IndexOf($"\"{member}\":\"", StringComparison.Ordinal) + member.Length + 4;

        return [.. bytes[..at], .. inserted, .. bytes[at..]];
    }

    [Fact]
    public void Computes_the_thumbprint_RFC_7638_prints_for_its_own_example()
    {
        AccountKey key = Key(RsaJwk(Rfc7638ExampleModulus));

        Assert.Equal(Rfc7638ExampleThumbprint, key.Thumbprint);
        Assert.Equal(JwsAlgorithm.RS256, key.Algorithm);
    }

    [Theory]
    [InlineData("P-256", P256XLeadingZeroX, P256XLeadingZeroY, 32, P256XLeadingZeroThumbprint)]
    [InlineData("P-256", P256YLeadingZeroX, P256YLeadingZeroY, 32, P256YLeadingZeroThumbprint)]
    [InlineData("P-384", P384XLeadingZeroX, P384XLeadingZeroY, 48, P384XLeadingZeroThumbprint)]
    [InlineData("P-521", P521XLeadingZeroX, P521XLeadingZeroY, 66, P521XLeadingZeroThumbprint)]
    public void Keeps_the_leading_zero_octet_of_a_fixed_length_ECDSA_coordinate(
        string curve,
        string x,
        string y,
        int coordinateLength,
        string thumbprint)
    {
        // The crafted coordinate really does begin with a zero octet at the curve's full length;
        // otherwise this test would prove nothing.
        Assert.Equal(coordinateLength, Base64Url.DecodeFromChars(x).Length);
        Assert.Equal(coordinateLength, Base64Url.DecodeFromChars(y).Length);
        Assert.Equal(0, Math.Min(Base64Url.DecodeFromChars(x)[0], Base64Url.DecodeFromChars(y)[0]));

        AccountKey key = Key(EcJwk(curve, x, y));

        Assert.Equal(thumbprint, key.Thumbprint);
        Assert.Equal(
            ExpectedThumbprint($$"""{"crv":"{{curve}}","kty":"EC","x":"{{x}}","y":"{{y}}"}"""),
            key.Thumbprint);
    }

    [Theory]
    [InlineData("P-256", P256XLeadingZeroX, P256XLeadingZeroY, true, P256XLeadingZeroThumbprint)]
    [InlineData("P-256", P256YLeadingZeroX, P256YLeadingZeroY, false, P256YLeadingZeroThumbprint)]
    [InlineData("P-384", P384XLeadingZeroX, P384XLeadingZeroY, true, P384XLeadingZeroThumbprint)]
    [InlineData("P-521", P521XLeadingZeroX, P521XLeadingZeroY, true, P521XLeadingZeroThumbprint)]
    public void Pads_a_coordinate_a_client_sent_with_its_leading_zero_stripped_back_to_the_curve_length(
        string curve,
        string x,
        string y,
        bool stripX,
        string thumbprint)
    {
        // A client that encodes coordinates as integers sends 31 bytes for this key. It is the
        // same key, so it must land on the same Account.
        string sentX = stripX ? Stripped(x) : x;
        string sentY = stripX ? y : Stripped(y);

        AccountKey key = Key(EcJwk(curve, sentX, sentY));

        Assert.Equal(thumbprint, key.Thumbprint);
    }

    [Fact]
    public void Strips_an_additional_leading_zero_octet_from_an_RSA_modulus_and_exponent()
    {
        // RFC 7518 wants these minimal. A client that sends the sign octet a DER INTEGER carries
        // has the same key, so it must land on the same Account.
        AccountKey key = Key(RsaJwk(WithExtraLeadingZero(Rfc7638ExampleModulus), WithExtraLeadingZero("AQAB")));

        Assert.Equal(Rfc7638ExampleThumbprint, key.Thumbprint);
    }

    [Theory]
    [InlineData("P-256", P256XLeadingZeroX, P256XLeadingZeroY, "x", 1, P256XLeadingZeroThumbprint)]
    [InlineData("P-256", P256XLeadingZeroX, P256XLeadingZeroY, "x", 5, P256XLeadingZeroThumbprint)]
    [InlineData("P-256", P256XLeadingZeroX, P256XLeadingZeroY, "y", 1, P256XLeadingZeroThumbprint)]
    [InlineData("P-256", P256XLeadingZeroX, P256XLeadingZeroY, "y", 5, P256XLeadingZeroThumbprint)]
    [InlineData("P-384", P384XLeadingZeroX, P384XLeadingZeroY, "x", 1, P384XLeadingZeroThumbprint)]
    [InlineData("P-384", P384XLeadingZeroX, P384XLeadingZeroY, "x", 5, P384XLeadingZeroThumbprint)]
    [InlineData("P-384", P384XLeadingZeroX, P384XLeadingZeroY, "y", 1, P384XLeadingZeroThumbprint)]
    [InlineData("P-384", P384XLeadingZeroX, P384XLeadingZeroY, "y", 5, P384XLeadingZeroThumbprint)]
    [InlineData("P-521", P521XLeadingZeroX, P521XLeadingZeroY, "x", 1, P521XLeadingZeroThumbprint)]
    [InlineData("P-521", P521XLeadingZeroX, P521XLeadingZeroY, "x", 5, P521XLeadingZeroThumbprint)]
    [InlineData("P-521", P521XLeadingZeroX, P521XLeadingZeroY, "y", 1, P521XLeadingZeroThumbprint)]
    [InlineData("P-521", P521XLeadingZeroX, P521XLeadingZeroY, "y", 5, P521XLeadingZeroThumbprint)]
    public void A_coordinate_with_zero_octets_prepended_past_the_curve_length_is_the_same_key(
        string curve,
        string x,
        string y,
        string padded,
        int zeros,
        string thumbprint)
    {
        // The counterpart of the stripped coordinate above (#1192): a client that writes the
        // coordinate as an integer with sign octets sends it longer than the curve. It is the same
        // key, so it has the same thumbprint and lands on the same Account, and the canonical JWK
        // carries the coordinate at the curve's length again.
        string jwk = EcJwk(curve, padded is "x" ? WithLeadingZeros(x, zeros) : x, padded is "y" ? WithLeadingZeros(y, zeros) : y);
        string canonical = $$"""{"crv":"{{curve}}","kty":"EC","x":"{{x}}","y":"{{y}}"}""";

        foreach (AccountKeyParseResult result in new[] { Parse(jwk), ParseCertificateKey(jwk) })
        {
            Assert.True(result.IsValid, result.Failure);
            Assert.Equal(thumbprint, result.Key.Thumbprint);
            Assert.Equal(canonical, result.Key.CanonicalJwk);
        }
    }

    [Theory]
    [InlineData("n", 1)]
    [InlineData("n", 3)]
    [InlineData("e", 1)]
    [InlineData("e", 3)]
    public void An_RSA_modulus_or_exponent_with_zero_octets_prepended_is_the_same_key(string padded, int zeros)
    {
        // RFC 7518 §6.3.1 wants both minimal; a padded form is the same key and must not be a
        // second thumbprint for it (#1192).
        string jwk = RsaJwk(
            padded is "n" ? WithLeadingZeros(Rfc7638ExampleModulus, zeros) : Rfc7638ExampleModulus,
            padded is "e" ? WithLeadingZeros("AQAB", zeros) : "AQAB");

        foreach (AccountKeyParseResult result in new[] { Parse(jwk), ParseCertificateKey(jwk) })
        {
            Assert.True(result.IsValid, result.Failure);
            Assert.Equal(Rfc7638ExampleThumbprint, result.Key.Thumbprint);
            Assert.Equal($$"""{"e":"AQAB","kty":"RSA","n":"{{Rfc7638ExampleModulus}}"}""", result.Key.CanonicalJwk);
        }
    }

    [Theory]
    [InlineData("AA")]
    [InlineData("AAA")]
    [InlineData("AQ")]
    [InlineData("Ag")]
    [InlineData("BA")]
    [InlineData("Aw")]
    [InlineData("AQAC")]
    [InlineData("AQAA")]
    public void Rejects_an_RSA_public_exponent_below_65537_or_even_for_an_Account_key(string exponent)
    {
        // 0, 1, 2, 3, 4, 65538 (even) and 65536 (even and below the floor). e = 1 lets anyone forge
        // a signature from the public key alone, which is the case that matters.
        AccountKeyParseResult result = Parse(RsaJwk(Rfc7638ExampleModulus, exponent));

        Assert.False(result.IsValid);
        Assert.StartsWith("The RSA public exponent must be", result.Failure);
    }

    [Theory]
    [InlineData("AQAC", "The RSA public exponent must be odd.")]
    [InlineData("AQ", "The RSA public exponent must be at least 65537.")]
    [InlineData("Aw", "The RSA public exponent must be at least 65537.")]
    [InlineData("AA", "The RSA public exponent must be odd.")]
    public void Names_the_defect_of_an_RSA_public_exponent_it_refuses(string exponent, string failure)
    {
        Assert.Equal(failure, Parse(RsaJwk(Rfc7638ExampleModulus, exponent)).Failure);
    }

    [Fact]
    public void Accepts_the_smallest_RSA_public_exponent_an_Account_key_may_have_and_larger_odd_ones()
    {
        // 65537 is AQAB; 65539 and a five-octet exponent also pass.
        Assert.True(Parse(RsaJwk(Rfc7638ExampleModulus, "AQAB")).IsValid);
        Assert.True(Parse(RsaJwk(Rfc7638ExampleModulus, "AQAD")).IsValid);
        Assert.True(Parse(RsaJwk(Rfc7638ExampleModulus, "AQAAAAE")).IsValid);
    }

    [Fact]
    public void Rejects_an_even_RSA_modulus()
    {
        byte[] modulus = Base64Url.DecodeFromChars(Rfc7638ExampleModulus);
        modulus[^1] &= 0xFE;
        string jwk = RsaJwk(Base64Url.EncodeToString(modulus));

        Assert.Equal("The RSA modulus must be odd.", Parse(jwk).Failure);
        Assert.Equal("The RSA modulus must be odd.", ParseCertificateKey(jwk).Failure);
    }

    [Theory]
    [InlineData("AQ")]
    [InlineData("AA")]
    [InlineData("AAA")]
    [InlineData("Ag")]
    [InlineData("AQAC")]
    public void Rejects_an_RSA_public_exponent_that_is_no_key_at_all_for_a_certificate_key_too(string exponent)
    {
        AccountKeyParseResult result = ParseCertificateKey(RsaJwk(Rfc7638ExampleModulus, exponent));

        Assert.False(result.IsValid);
        Assert.StartsWith("The RSA public exponent must be", result.Failure);
    }

    [Theory]
    [InlineData("Aw")]
    [InlineData("AQAB")]
    public void Accepts_a_small_odd_RSA_public_exponent_for_a_certificate_key(string exponent)
    {
        // e = 3 is a real key a template may have allowed, and its holder must still be able to revoke.
        Assert.True(ParseCertificateKey(RsaJwk(Rfc7638ExampleModulus, exponent)).IsValid);
        Assert.Equal(exponent is "AQAB", Parse(RsaJwk(Rfc7638ExampleModulus, exponent)).IsValid);
    }

    [Fact]
    public void Rejects_an_RSA_public_exponent_longer_than_64_bits_on_both_paths_and_accepts_one_of_64_bits()
    {
        // Windows CNG throws when it imports an exponent of more than 8 octets, which would reach the client as a 500.
        string tooLong = Base64Url.EncodeToString([1, 0, 0, 0, 0, 0, 0, 0, 1]);
        string longest = Base64Url.EncodeToString([0x80, 0, 0, 0, 0, 0, 0, 1]);

        Assert.Equal("The RSA public exponent must be at most 64 bits.", Parse(RsaJwk(Rfc7638ExampleModulus, tooLong)).Failure);
        Assert.Equal("The RSA public exponent must be at most 64 bits.", ParseCertificateKey(RsaJwk(Rfc7638ExampleModulus, tooLong)).Failure);
        Assert.False(Key(RsaJwk(Rfc7638ExampleModulus, longest)).Verify(new byte[3], new byte[256]));
    }

    [Fact]
    public void Accepts_an_8192_bit_RSA_key_and_verifies_with_it()
    {
        string jwk = RsaJwk(Rsa8192Modulus, Rsa8192Exponent);
        byte[] input = Encoding.ASCII.GetBytes("protected.payload");
        byte[] signature = Base64Url.DecodeFromChars(Rsa8192Signature);

        // The platform really verifies at the largest size the ACME Server accepts.
        Assert.True(Key(jwk).Verify(input, signature));
        Assert.True(ParseCertificateKey(jwk).Key!.Verify(input, signature));
    }

    [Fact]
    public void Rejects_an_RSA_key_larger_than_8192_bits_on_both_paths()
    {
        // 1025 octets: one more than 8192 bits. Odd modulus, so only the size is wrong.
        string modulus = Base64Url.EncodeToString(new byte[] { 0x80 }.Concat(new byte[1023]).Concat(new byte[] { 1 }).ToArray());

        Assert.Equal("RSA keys must be at most 8192 bits.", Parse(RsaJwk(modulus)).Failure);
        Assert.Equal("RSA keys must be at most 8192 bits.", ParseCertificateKey(RsaJwk(modulus)).Failure);
    }

    [Theory]
    [InlineData("kty")]
    [InlineData("crv")]
    [InlineData("x")]
    [InlineData("y")]
    [InlineData("n")]
    [InlineData("e")]
    public void A_member_holding_invalid_UTF8_or_an_unpaired_surrogate_escape_is_refused_on_both_paths(string member)
    {
        string valid = member is "n" or "e"
            ? RsaJwk(Rfc7638ExampleModulus)
            : EcJwk("P-256", P256XLeadingZeroX, P256XLeadingZeroY);

        foreach (byte[] inserted in new byte[][] { "\\uD800"u8.ToArray(), [0xEA] })
        {
            using var document = JsonDocument.Parse(WithInsertedIntoMember(valid, member, inserted));

            Assert.False(AccountKey.Parse(document.RootElement).IsValid);
            Assert.False(AccountKey.ParseCertificateKey(document.RootElement).IsValid);
        }
    }

    [Theory]
    [InlineData("P-256", P256XLeadingZeroX, P256XLeadingZeroY, JwsAlgorithm.ES256)]
    [InlineData("P-384", P384XLeadingZeroX, P384XLeadingZeroY, JwsAlgorithm.ES384)]
    [InlineData("P-521", P521XLeadingZeroX, P521XLeadingZeroY, JwsAlgorithm.ES512)]
    public void Binds_each_curve_to_its_one_algorithm(string curve, string x, string y, JwsAlgorithm algorithm)
    {
        Assert.Equal(algorithm, Key(EcJwk(curve, x, y)).Algorithm);
    }

    [Fact]
    public void Serialises_the_canonical_JWK_with_required_members_only_in_lexicographic_order()
    {
        AccountKey key = Key(
            $$"""{"use":"sig","y":"{{P256XLeadingZeroY}}","kty":"EC","kid":"my-key","x":"{{P256XLeadingZeroX}}","crv":"P-256"}""");

        Assert.Equal(
            $$"""{"crv":"P-256","kty":"EC","x":"{{P256XLeadingZeroX}}","y":"{{P256XLeadingZeroY}}"}""",
            key.CanonicalJwk);
    }

    [Fact]
    public void Reads_back_from_its_canonical_form_to_the_same_thumbprint()
    {
        AccountKey key = Key(EcJwk("P-521", Stripped(P521XLeadingZeroX), P521XLeadingZeroY));

        var stored = AccountKey.FromCanonicalJwk(key.CanonicalJwk);

        Assert.Equal(key.Thumbprint, stored.Thumbprint);
        Assert.Equal(key.CanonicalJwk, stored.CanonicalJwk);
    }

    [Theory]
    [InlineData("P-256", P256XLeadingZeroX, P256XLeadingZeroY, P256XLeadingZeroD, "SHA256")]
    [InlineData("P-384", P384XLeadingZeroX, P384XLeadingZeroY, P384XLeadingZeroD, "SHA384")]
    [InlineData("P-521", P521XLeadingZeroX, P521XLeadingZeroY, P521XLeadingZeroD, "SHA512")]
    public void Verifies_an_ECDSA_signature_in_the_fixed_length_concatenated_form(
        string curve,
        string x,
        string y,
        string d,
        string hashName)
    {
        AccountKey key = Key(EcJwk(curve, x, y));
        byte[] input = Encoding.ASCII.GetBytes("protected.payload");

        using var signer = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.CreateFromFriendlyName(curve switch
            {
                "P-256" => "nistP256",
                "P-384" => "nistP384",
                _ => "nistP521",
            }),
            Q = new ECPoint { X = Base64Url.DecodeFromChars(x), Y = Base64Url.DecodeFromChars(y) },
            D = Base64Url.DecodeFromChars(d),
        });
        byte[] signature = signer.SignData(input, new HashAlgorithmName(hashName), DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        Assert.True(key.Verify(input, signature));
        Assert.False(key.Verify(Encoding.ASCII.GetBytes("protected.tampered"), signature));
        Assert.False(key.Verify(input, signature.AsSpan(..^1)));
    }

    [Fact]
    public void Verifies_an_RSA_signature_with_PKCS1_padding()
    {
        using var signer = RSA.Create(2048);
        RSAParameters parameters = signer.ExportParameters(includePrivateParameters: false);
        AccountKey key = Key(RsaJwk(
            Base64Url.EncodeToString(parameters.Modulus!),
            Base64Url.EncodeToString(parameters.Exponent!)));
        byte[] input = Encoding.ASCII.GetBytes("protected.payload");

        byte[] signature = signer.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        Assert.True(key.Verify(input, signature));
        Assert.False(key.Verify(Encoding.ASCII.GetBytes("protected.tampered"), signature));
    }

    [Theory]
    [InlineData("[]", "The JWK is not a JSON object.")]
    [InlineData("{}", "The JWK has no 'kty' member.")]
    [InlineData("""{"kty":5}""", "The JWK has no 'kty' member.")]
    [InlineData("""{"kty":"oct","k":"AQAB"}""", "Key type 'oct' is not supported; use an RSA, EC or AKP (ML-DSA) key.")]
    [InlineData("""{"kty":"OKP","crv":"Ed25519","x":"AQAB"}""", "Key type 'OKP' is not supported; use an RSA, EC or AKP (ML-DSA) key.")]
    [InlineData("""{"kty":"RSA","e":"AQAB"}""", "An RSA JWK needs base64url 'n' and 'e' members.")]
    [InlineData("""{"kty":"RSA","n":"not base64url!","e":"AQAB"}""", "An RSA JWK needs base64url 'n' and 'e' members.")]
    [InlineData("""{"kty":"RSA","n":"","e":"AQAB"}""", "An RSA JWK needs base64url 'n' and 'e' members.")]
    [InlineData("""{"kty":"RSA","n":"AQAB","e":"AQAB"}""", "RSA keys must be at least 2048 bits.")]
    [InlineData("""{"kty":"EC","x":"AQAB","y":"AQAB"}""", "An EC JWK needs a 'crv' member.")]
    [InlineData("""{"kty":"EC","crv":"secp256k1","x":"AQAB","y":"AQAB"}""", "Curve 'secp256k1' is not supported; use P-256, P-384 or P-521.")]
    [InlineData("""{"kty":"EC","crv":"P-256","x":"AQAB"}""", "An EC JWK needs base64url 'x' and 'y' members.")]
    [InlineData("""{"kty":"EC","crv":"P-256","y":"AQAB"}""", "An EC JWK needs base64url 'x' and 'y' members.")]
    [InlineData("""{"kty":"RSA","n":"AQAB"}""", "An RSA JWK needs base64url 'n' and 'e' members.")]
    [InlineData("""{"kty":"EC","crv":"P-256","x":"AQAB","y":"AQAB"}""", "The point is not on curve 'P-256'.")]
    public void Rejects_a_JWK_that_cannot_be_an_Account_key(string jwk, string failure)
    {
        AccountKeyParseResult result = Parse(jwk);

        Assert.False(result.IsValid);
        Assert.Equal(failure, result.Failure);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Rejects_a_coordinate_longer_than_the_curve_allows(bool lengthenX)
    {
        // 33 octets with a non-zero first octet is not a P-256 coordinate with padding; it is
        // another number entirely.
        string tooLongX = lengthenX ? Base64Url.EncodeToString([1, .. Base64Url.DecodeFromChars(P256XLeadingZeroX)]) : P256XLeadingZeroX;
        string tooLongY = lengthenX ? P256XLeadingZeroY : Base64Url.EncodeToString([1, .. Base64Url.DecodeFromChars(P256XLeadingZeroY)]);

        AccountKeyParseResult result = Parse(EcJwk("P-256", tooLongX, tooLongY));

        Assert.Equal("A coordinate is longer than curve 'P-256' allows.", result.Failure);
    }

    [Theory]
    [InlineData("P-256", "nistP256", "one")]
    [InlineData("P-256", "nistP256", "origin")]
    [InlineData("P-256", "nistP256", "real x, y off by one")]
    [InlineData("P-384", "nistP384", "one")]
    [InlineData("P-384", "nistP384", "origin")]
    [InlineData("P-384", "nistP384", "real x, y off by one")]
    [InlineData("P-521", "nistP521", "one")]
    [InlineData("P-521", "nistP521", "origin")]
    [InlineData("P-521", "nistP521", "real x, y off by one")]
    public void Rejects_a_point_that_is_not_on_the_curve_on_every_curve_and_for_either_use(string curveName, string friendlyName, string point)
    {
        // The check rests on the platform refusing the point, so it is proven per curve: (1, 1), the
        // origin, and a real key's x with a y one off, which no point with that x has.
        using var real = ECDsa.Create(ECCurve.CreateFromFriendlyName(friendlyName));
        ECParameters parameters = real.ExportParameters(includePrivateParameters: false);
        byte[] offByOne = (byte[])parameters.Q.Y!.Clone();
        offByOne[^1] ^= 0x01;
        string jwk = point switch
        {
            "one" => EcJwk(curveName, "AQ", "AQ"),
            "origin" => EcJwk(curveName, "AA", "AA"),
            _ => EcJwk(curveName, Base64Url.EncodeToString(parameters.Q.X!), Base64Url.EncodeToString(offByOne)),
        };

        AccountKeyParseResult account = Parse(jwk);
        AccountKeyParseResult certificate = ParseCertificateKey(jwk);

        Assert.Equal($"The point is not on curve '{curveName}'.", account.Failure);
        Assert.Equal($"The point is not on curve '{curveName}'.", certificate.Failure);
    }

    [Theory]
    [InlineData("P-256", "x + p")]
    [InlineData("P-256", "y + p")]
    [InlineData("P-256", "x = p")]
    [InlineData("P-384", "x + p")]
    [InlineData("P-384", "y + p")]
    [InlineData("P-384", "x = p")]
    [InlineData("P-521", "x + p")]
    [InlineData("P-521", "y + p")]
    [InlineData("P-521", "x = p")]
    public void Rejects_a_coordinate_at_or_above_the_field_prime_on_every_curve_and_for_either_use(string curve, string variant)
    {
        // The same point mod p, so only a range check tells the two apart; reducing it instead would
        // give one key a second thumbprint, and so a second Account.
        (byte[] x, byte[] y, byte[] raisedX, byte[] raisedY) = FieldPrimeCoordinates.Point(curve, variant);
        string canonical = EcJwk(curve, Base64Url.EncodeToString(x), Base64Url.EncodeToString(y));
        string raised = EcJwk(curve, Base64Url.EncodeToString(raisedX), Base64Url.EncodeToString(raisedY));

        Assert.True(Parse(canonical).IsValid, "The canonical point must be an Account key, or the refusal below proves nothing.");
        Assert.True(ParseCertificateKey(canonical).IsValid);
        Assert.Equal($"The point is not on curve '{curve}'.", Parse(raised).Failure);
        Assert.Equal($"The point is not on curve '{curve}'.", ParseCertificateKey(raised).Failure);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Rejects_a_generated_P521_key_with_the_field_prime_added_to_a_coordinate_for_either_use(bool raiseX)
    {
        // P-521 coordinates have 7 spare bits, so every real key has such a second encoding.
        using var real = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        ECParameters parameters = real.ExportParameters(includePrivateParameters: false);
        byte[] x = raiseX ? FieldPrimeCoordinates.Raised("P-521", parameters.Q.X!) : parameters.Q.X!;
        byte[] y = raiseX ? parameters.Q.Y! : FieldPrimeCoordinates.Raised("P-521", parameters.Q.Y!);
        string jwk = EcJwk("P-521", Base64Url.EncodeToString(x), Base64Url.EncodeToString(y));

        Assert.Equal("The point is not on curve 'P-521'.", Parse(jwk).Failure);
        Assert.Equal("The point is not on curve 'P-521'.", ParseCertificateKey(jwk).Failure);
    }

    /// <summary>The JWK with <paramref name="member"/> given once more, as its first member, holding <paramref name="value"/>.</summary>
    private static string WithEarlierOccurrence(string jwk, string member, string value) =>
        $$"""{"{{member}}":"{{value}}",{{jwk[1..]}}""";

    [Theory]
    [InlineData("kty", "RSA")]
    [InlineData("crv", "P-384")]
    [InlineData("x", P256YLeadingZeroX)]
    [InlineData("y", P256YLeadingZeroY)]
    public void An_EC_JWK_that_repeats_a_member_is_read_as_its_last_occurrence(string member, string earlier)
    {
        // RFC 7517 §4 and RFC 7515 §4: a repeated member is rejected or read as the lexically last
        // one. The ACME Server reads the last, so the key is the JWK made of its last members, and
        // the thumbprint is that key's.
        AccountKey key = Key(WithEarlierOccurrence(EcJwk("P-256", P256XLeadingZeroX, P256XLeadingZeroY), member, earlier));

        Assert.Equal(P256XLeadingZeroThumbprint, key.Thumbprint);
        Assert.Equal($$"""{"crv":"P-256","kty":"EC","x":"{{P256XLeadingZeroX}}","y":"{{P256XLeadingZeroY}}"}""", key.CanonicalJwk);
    }

    [Theory]
    [InlineData("kty", "EC")]
    [InlineData("n", Rsa8192Modulus)]
    [InlineData("e", "Aw")]
    public void An_RSA_JWK_that_repeats_a_member_is_read_as_its_last_occurrence(string member, string earlier)
    {
        AccountKey key = Key(WithEarlierOccurrence(RsaJwk(Rfc7638ExampleModulus), member, earlier));

        Assert.Equal(Rfc7638ExampleThumbprint, key.Thumbprint);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void An_EC_JWK_that_repeats_both_coordinates_is_the_key_its_last_coordinates_make(bool leadingZeroInXLast)
    {
        // Two whole points, one after the other: the thumbprint is that of the later one, never of
        // the earlier one or of a mix of the two.
        (string firstX, string firstY, string lastX, string lastY, string expected) = leadingZeroInXLast
            ? (P256YLeadingZeroX, P256YLeadingZeroY, P256XLeadingZeroX, P256XLeadingZeroY, P256XLeadingZeroThumbprint)
            : (P256XLeadingZeroX, P256XLeadingZeroY, P256YLeadingZeroX, P256YLeadingZeroY, P256YLeadingZeroThumbprint);

        AccountKey key = Key($$"""{"kty":"EC","crv":"P-256","x":"{{firstX}}","y":"{{firstY}}","x":"{{lastX}}","y":"{{lastY}}"}""");

        Assert.Equal(expected, key.Thumbprint);
    }

    [Theory]
    [InlineData(new byte[] { 0 }, new byte[] { 0 })]
    [InlineData(new byte[] { 0, 0, 0 }, new byte[] { 0 })]
    [InlineData(new byte[] { 0, 0, 1 }, new byte[] { 1 })]
    [InlineData(new byte[] { 1, 0 }, new byte[] { 1, 0 })]
    public void Stripping_leading_zeros_keeps_one_octet_of_an_all_zero_value(byte[] value, byte[] expected)
    {
        // An empty integer is not a number, so a value of zeros only becomes a single zero octet.
        Assert.Equal(expected, AccountKey.StripLeadingZeros(value));
    }
}
