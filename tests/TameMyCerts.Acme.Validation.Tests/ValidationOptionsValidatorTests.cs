using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Validation.Tests;

public sealed class ValidationOptionsValidatorTests
{
    private static readonly ImplementedChallengeType[] s_implemented =
    [
        new(Dns01ChallengeValidator.ChallengeType),
        new(Http01ChallengeValidator.ChallengeType),
        new(TlsAlpn01ChallengeValidator.ChallengeType),
    ];

    private static ValidateOptionsResult Validate(ValidationOptions options) =>
        new ValidationOptionsValidator(s_implemented, new StubServerUrls()).Validate(null, options);

    [Fact]
    public void Accepts_the_defaults()
    {
        Assert.True(Validate(new ValidationOptions()).Succeeded);
    }

    [Fact]
    public void The_default_schedule_is_two_retries_the_last_twenty_seconds_after_the_first_attempt()
    {
        Assert.Null(new ValidationOptions().RetryDelays);
        Assert.True(ValidationOptions.TryParseRetryDelays(ValidationOptions.DefaultRetryDelays, out IReadOnlyList<TimeSpan> delays, out _));
        Assert.Equal([TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(15)], delays);
    }

    [Theory]
    [InlineData(new string[0], 0)]
    [InlineData(new[] { "00:00:05" }, 1)]
    [InlineData(new[] { "00:00:00" }, 1)]
    [InlineData(new[] { "00:00:05", "00:01:00", "02:00:00" }, 3)]
    public void Reads_a_schedule_one_delay_per_entry(string[] configured, int count)
    {
        Assert.True(ValidationOptions.TryParseRetryDelays(configured, out IReadOnlyList<TimeSpan> delays, out string? failure));
        Assert.Null(failure);
        Assert.Equal(count, delays.Count);
    }

    [Theory]
    [InlineData(new[] { "soon" }, "soon")]
    [InlineData(new[] { "00:00:10", "-00:00:01" }, "-00:00:01")]
    public void Refuses_an_entry_that_is_not_a_non_negative_delay(string[] configured, string offending)
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { RetryDelays = configured });

        Assert.True(result.Failed);
        Assert.Equal(
            $"Acme:Validation:RetryDelays: '{offending}' is not a non-negative hh:mm:ss delay.",
            Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Refuses_a_pool_without_a_worker(int workers)
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { MaximumConcurrentAttempts = workers });

        Assert.True(result.Failed);
        Assert.Equal("Acme:Validation:MaximumConcurrentAttempts must be at least 1.", Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Refuses_a_share_that_would_leave_every_Account_without_a_worker(int workers)
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { MaximumConcurrentAttemptsPerAccount = workers });

        Assert.True(result.Failed);
        Assert.Equal("Acme:Validation:MaximumConcurrentAttemptsPerAccount must be at least 1.", Assert.Single(result.Failures!));
    }

    [Fact]
    public void Accepts_one_worker_and_a_share_of_one()
    {
        Assert.True(Validate(new ValidationOptions { MaximumConcurrentAttempts = 1, MaximumConcurrentAttemptsPerAccount = 1 }).Succeeded);
    }

    [Fact]
    public void Attempts_ten_Challenges_at_once_unless_told_otherwise()
    {
        Assert.Equal(10, new ValidationOptions().MaximumConcurrentAttempts);
    }

    [Fact]
    public void Lets_one_Account_hold_two_of_them_unless_told_otherwise()
    {
        Assert.Equal(2, new ValidationOptions().MaximumConcurrentAttemptsPerAccount);
    }

    [Fact]
    public void The_default_Retry_After_cap_is_the_600_seconds_acme_sh_accepts()
    {
        Assert.Equal(TimeSpan.FromSeconds(600), new ValidationOptions().MaximumRetryAfter);
    }

    [Theory]
    [InlineData("00:00:00")]
    [InlineData("00:00:00.5")]
    public void Refuses_a_Retry_After_cap_under_one_second(string configured)
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { MaximumRetryAfter = TimeSpan.Parse(configured, System.Globalization.CultureInfo.InvariantCulture) });

        Assert.True(result.Failed);
        Assert.Equal("Acme:Validation:MaximumRetryAfter must be at least 1 second.", Assert.Single(result.Failures!));
    }

    [Fact]
    public void Accepts_a_Retry_After_cap_of_exactly_one_second()
    {
        Assert.True(Validate(new ValidationOptions { MaximumRetryAfter = TimeSpan.FromSeconds(1) }).Succeeded);
    }

    [Fact]
    public void Refuses_to_be_made_without_the_implemented_challenge_types_or_the_addresses_of_the_server()
    {
        Assert.Equal(
            "implemented",
            Assert.Throws<ArgumentNullException>(() => new ValidationOptionsValidator(null!, new StubServerUrls())).ParamName);
        Assert.Equal(
            "urls",
            Assert.Throws<ArgumentNullException>(() => new ValidationOptionsValidator(s_implemented, null!)).ParamName);
    }

    [Fact]
    public void No_address_range_is_configured_by_default()
    {
        // ADR 0045: a default that permitted only the private ranges would refuse the deployments
        // that run routable address space on their own internal network, which are exactly the
        // deployments this product is for.
        var options = new ValidationOptions();

        Assert.All(
            new[]
            {
                options.DeniedConnectionTargets,
                options.PermittedConnectionTargets,
                options.DeniedQueryTargets,
                options.PermittedQueryTargets,
            },
            Assert.Null);
    }

    [Theory]
    [InlineData(new object[] { new string[0] })]
    [InlineData(new object[] { new[] { "10.0.0.0/8" } })]
    [InlineData(new object[] { new[] { "10.0.0.0/8", "fc00::/7", "192.168.0.0/16" } })]
    public void Reads_a_list_of_ranges_one_range_per_entry(string[] configured)
    {
        Assert.True(NetworkRangeList.TryParse(configured, out IReadOnlyList<System.Net.IPNetwork> networks, out string? failure));
        Assert.Null(failure);
        Assert.Equal(configured.Select(System.Net.IPNetwork.Parse), networks);
    }

    [Fact]
    public void Reads_a_range_whose_host_bits_are_set_as_the_range_holding_that_host()
    {
        Assert.True(NetworkRangeList.TryParse(["10.1.2.3/24"], out IReadOnlyList<System.Net.IPNetwork> networks, out _));
        Assert.Equal("10.1.2.0/24", Assert.Single(networks).ToString());
    }

    [Theory]
    [InlineData("10.1/16", "10.1.0.0/16")]
    [InlineData("10.0.0/8", "10.0.0.0/8")]
    [InlineData("10/8", "10.0.0.0/8")]
    public void Refuses_a_range_written_in_classful_shorthand(string configured, string expansion)
    {
        // IPAddress.Parse reads '10.1/16' as 10.0.0.1, so the range would silently become
        // 10.0.0.0/16 — a different set of hosts on either side of a security boundary.
        ValidateOptionsResult result = Validate(new ValidationOptions { DeniedConnectionTargets = [configured] });

        Assert.True(result.Failed);
        Assert.Equal(
            $"Acme:Validation:DeniedConnectionTargets: '{configured}' is not a CIDR range; write the network "
                + $"address in full, as '{expansion}'.",
            Assert.Single(result.Failures!));
    }

    [Fact]
    public void The_platform_reads_a_part_with_a_leading_zero_as_octal_and_one_with_0x_as_hexadecimal()
    {
        // Why the next test exists: what a reader takes for 10.0.0.0/8 the platform takes for
        // 8.0.0.0/8, with nothing to say so.
        Assert.Equal(System.Net.IPNetwork.Parse("8.0.0.0/8"), System.Net.IPNetwork.Parse("010.0.0.0/8"));
        Assert.Equal(System.Net.IPNetwork.Parse("10.0.0.0/8"), System.Net.IPNetwork.Parse("0x0a.0.0.0/8"));
    }

    [Theory]
    [InlineData("010.0.0.0/8", "8.0.0.0/8")]
    [InlineData("0x0a.0.0.0/8", "10.0.0.0/8")]
    [InlineData("192.168.001.0/24", "192.168.1.0/24")]
    [InlineData("10.0.0.00/24", "10.0.0.0/24")]
    public void Refuses_a_range_with_a_part_not_written_in_plain_decimal_naming_how_it_would_be_read(string configured, string reading)
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { PermittedConnectionTargets = [configured] });

        Assert.True(result.Failed);
        Assert.Equal(
            $"Acme:Validation:PermittedConnectionTargets: '{configured}' is ambiguous: a part with a leading zero is "
                + $"read as octal or hexadecimal, which makes it '{reading}'; write each part of the address in "
                + "decimal without leading zeros.",
            Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData("::ffff:10.0.0.0/104", "10.0.0.0/8")]
    [InlineData("::ffff:0a00:0/104", "10.0.0.0/8")]
    [InlineData("::FFFF:192.0.2.77/120", "192.0.2.0/24")]
    [InlineData("::ffff:0.0.0.0/96", "0.0.0.0/0")]
    [InlineData("::ffff:198.51.100.7/128", "198.51.100.7/32")]
    public void Refuses_a_range_written_IPv4_mapped_naming_its_IPv4_form(string configured, string ipv4)
    {
        // An address is judged in its IPv4 form however it arrived, so this range would match
        // nothing, and a deny list holding it would deny nothing.
        ValidateOptionsResult result = Validate(new ValidationOptions { DeniedConnectionTargets = [configured] });

        Assert.True(result.Failed);
        Assert.Equal(
            $"Acme:Validation:DeniedConnectionTargets: '{configured}' is an IPv4 range written in its IPv4-mapped "
                + $"IPv6 form, and an address is always judged in its IPv4 form; write it as '{ipv4}'.",
            Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData("::ffff:0:0:0/96")]
    [InlineData("::/0")]
    [InlineData("::ffff:0:0/80")]
    [InlineData("2002::/16")]
    public void Reads_an_IPv6_range_that_is_not_in_the_IPv4_mapped_form(string configured)
    {
        // ::ffff:0:0:0/96 is the IPv4-translated prefix (RFC 2765), which is an IPv6 range in
        // its own right; a prefix shorter than 96 bits is no longer the mapped form either.
        Assert.True(Validate(new ValidationOptions { DeniedConnectionTargets = [configured] }).Succeeded);
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("10.0.0.0/33")]
    [InlineData("fc00::/129")]
    [InlineData("everything")]
    [InlineData("/8")]
    [InlineData("10.0.0.0.0/8")]
    public void Refuses_an_entry_that_is_not_a_CIDR_range(string configured)
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { PermittedQueryTargets = [configured] });

        Assert.True(result.Failed);
        Assert.Equal(
            $"Acme:Validation:PermittedQueryTargets: '{configured}' is not a CIDR range, such as '10.0.0.0/8' or 'fc00::/7'.",
            Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData(nameof(ValidationOptions.DeniedConnectionTargets))]
    [InlineData(nameof(ValidationOptions.PermittedConnectionTargets))]
    [InlineData(nameof(ValidationOptions.DeniedQueryTargets))]
    [InlineData(nameof(ValidationOptions.PermittedQueryTargets))]
    public void Names_the_setting_an_unreadable_range_was_written_in(string setting)
    {
        var options = new ValidationOptions();

        switch (setting)
        {
            case nameof(ValidationOptions.DeniedConnectionTargets):
                options.DeniedConnectionTargets = ["nonsense"];
                break;
            case nameof(ValidationOptions.PermittedConnectionTargets):
                options.PermittedConnectionTargets = ["nonsense"];
                break;
            case nameof(ValidationOptions.DeniedQueryTargets):
                options.DeniedQueryTargets = ["nonsense"];
                break;
            default:
                options.PermittedQueryTargets = ["nonsense"];
                break;
        }

        ValidateOptionsResult result = Validate(options);

        Assert.True(result.Failed);
        Assert.StartsWith($"Acme:Validation:{setting}: ", Assert.Single(result.Failures!), StringComparison.Ordinal);
    }

    [Fact]
    public void No_challenge_type_is_withheld_by_default()
    {
        // ADR 0053: a deployment that never narrowed its offer gets every type the build implements,
        // including one that ships later.
        Assert.Null(new ValidationOptions().OfferedChallengeTypes);
    }

    [Theory]
    [InlineData(null, "dns-01,http-01,tls-alpn-01")]
    [InlineData(new[] { "dns-01" }, "dns-01")]
    [InlineData(new[] { "DNS-01", "dns-01", "Http-01" }, "dns-01,http-01")]
    public void Reads_the_offered_challenge_types_without_regard_to_case_or_repetition(string[]? configured, string expected)
    {
        Assert.True(ValidationOptions.TryParseChallengeTypes(configured, ["dns-01", "http-01", "tls-alpn-01"], out IReadOnlySet<string> types, out string? failure));
        Assert.Null(failure);
        Assert.Equal(expected.Split(','), types.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Refuses_to_read_the_offered_challenge_types_without_the_types_the_build_implements()
    {
        Assert.Equal(
            "implemented",
            Assert.Throws<ArgumentNullException>(() => ValidationOptions.TryParseChallengeTypes(["dns-01"], null!, out _, out _)).ParamName);
    }

    [Theory]
    [InlineData(new[] { "dns01" }, "dns01")]
    [InlineData(new[] { "dns-01", "htp-01" }, "htp-01")]
    public void Refuses_an_offered_challenge_type_the_build_does_not_implement(string[] configured, string offending)
    {
        // A typo that silently narrowed the offer to nothing would be worse than a refusal to start.
        ValidateOptionsResult result = Validate(new ValidationOptions { OfferedChallengeTypes = configured });

        Assert.True(result.Failed);
        Assert.Equal(
            $"Acme:Validation:OfferedChallengeTypes: '{offending}' is not a challenge type this ACME Server implements; "
                + "it implements dns-01, http-01, tls-alpn-01.",
            Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData("02:00:01")]
    [InlineData("10675199.00:00:00")]
    [InlineData("3000000.00:00:00")]
    public void Refuses_a_delay_longer_than_a_pending_Authorization_lives_and_says_why(string delay)
    {
        // The Authorization has expired before such a delay is over, so the attempt after it can
        // never count. Two hours is still accepted (Reads_a_schedule_one_delay_per_entry). The two
        // longest delays were once accepted, and the first failed attempt that reached one threw in
        // Challenge.RecordFailedAttempt (now + delay is past year 9999): the Challenge stayed
        // processing and due, so every cycle probed its Validation Target again, without end.
        ValidateOptionsResult result = Validate(new ValidationOptions { RetryDelays = ["00:00:10", delay] });

        Assert.Equal(
            $"Acme:Validation:RetryDelays: '{delay}' is longer than 02:00:00, the lifetime of a pending Authorization: " +
            "no attempt after it could ever count.",
            Assert.Single(result.Failures!));
    }
}
