namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The challenge types a deployment offers, read from <c>Acme:Validation:OfferedChallengeTypes</c>
/// (ADR 0053): every implemented type unless the setting names fewer, re-read when it changes,
/// and stated in the Diagnostic Log. A value that cannot be read never reaches it (ADR 0059).
/// </summary>
public sealed class OfferedChallengeTypesTests
{
    private static readonly string[] s_implemented = ["dns-01", "http-01", "tls-alpn-01"];

    [Fact]
    public void Offers_every_implemented_type_when_nothing_is_configured()
    {
        OfferedChallengeTypes offered = ChallengeOffers.Every(s_implemented);

        Assert.All(s_implemented, type => Assert.True(offered.Offers(type)));
        Assert.False(offered.Offers("tls-alpn-02"));
    }

    [Fact]
    public void Offers_only_the_configured_types()
    {
        OfferedChallengeTypes offered = ChallengeOffers.Of(new ValidationOptions { OfferedChallengeTypes = ["dns-01"] }, s_implemented);

        Assert.True(offered.Offers("dns-01"));
        Assert.False(offered.Offers("http-01"));
        Assert.False(offered.Offers("tls-alpn-01"));
    }

    [Fact]
    public void Offers_a_type_configured_in_another_case_under_the_spelling_the_build_uses()
    {
        OfferedChallengeTypes offered = ChallengeOffers.Of(new ValidationOptions { OfferedChallengeTypes = ["HTTP-01"] }, s_implemented);

        Assert.True(offered.Offers("http-01"));
        Assert.False(offered.Offers("HTTP-01"));
    }

    [Fact]
    public void States_the_offer_in_effect_when_it_is_read()
    {
        var logger = new RecordingLogger<OfferedChallengeTypes>();

        _ = new OfferedChallengeTypes(
            s_implemented.Select(type => new ImplementedChallengeType(type)),
            new StaticOptionsMonitor(new ValidationOptions { OfferedChallengeTypes = ["tls-alpn-01", "dns-01"] }),
            logger);

        Assert.Equal("Acme:Validation:OfferedChallengeTypes is in effect: dns-01, tls-alpn-01.", Assert.Single(logger.Messages));
    }

    [Fact]
    public void Says_nothing_when_the_Diagnostic_Log_is_not_listening()
    {
        var logger = new RecordingLogger<OfferedChallengeTypes>(enabled: false);

        _ = new OfferedChallengeTypes(
            s_implemented.Select(type => new ImplementedChallengeType(type)),
            new StaticOptionsMonitor(new ValidationOptions()),
            logger);

        Assert.Empty(logger.Messages);
    }

    [Fact]
    public void Reads_the_offer_again_when_the_setting_changed()
    {
        var options = new ValidationOptions();
        var logger = new RecordingLogger<OfferedChallengeTypes>();
        OfferedChallengeTypes offered = new(
            s_implemented.Select(type => new ImplementedChallengeType(type)),
            new StaticOptionsMonitor(options),
            logger);

        Assert.True(offered.Offers("http-01"));

        options.OfferedChallengeTypes = ["dns-01"];

        Assert.False(offered.Offers("http-01"));
        Assert.True(offered.Offers("dns-01"));
        Assert.Equal(2, logger.Messages.Count);
    }

    [Fact]
    public void Refuses_to_be_built_without_its_settings_or_its_logger()
    {
        IEnumerable<ImplementedChallengeType> implemented = s_implemented.Select(type => new ImplementedChallengeType(type));

        Assert.Throws<ArgumentNullException>(() => new OfferedChallengeTypes(implemented, null!, new RecordingLogger<OfferedChallengeTypes>()));
        Assert.Throws<ArgumentNullException>(() => new OfferedChallengeTypes(implemented, new StaticOptionsMonitor(new ValidationOptions()), null!));
    }

    [Fact]
    public void Refuses_to_be_built_without_the_challenge_types_the_build_implements()
    {
        Assert.Equal(
            "implemented",
            Assert.Throws<ArgumentNullException>(() => new OfferedChallengeTypes(null!, new StaticOptionsMonitor(new ValidationOptions()), new RecordingLogger<OfferedChallengeTypes>())).ParamName);
    }

    [Fact]
    public void Reads_the_setting_once_while_it_has_not_changed()
    {
        var logger = new RecordingLogger<OfferedChallengeTypes>();
        OfferedChallengeTypes offered = new(
            s_implemented.Select(type => new ImplementedChallengeType(type)),
            new StaticOptionsMonitor(new ValidationOptions()),
            logger);

        Assert.True(offered.Offers("http-01"));
        Assert.True(offered.Offers("dns-01"));

        Assert.Single(logger.Messages);
    }
}
