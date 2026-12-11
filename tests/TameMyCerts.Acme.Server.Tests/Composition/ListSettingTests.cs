using System.Net;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Tests.Endpoints;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// A list setting is a JSON array, the shipped settings file sets none, and a list written as a
/// plain string is refused rather than skipped (ADR 0118).
/// </summary>
public sealed class ListSettingTests
{
    private const string RetryDelays = "Acme:Validation:RetryDelays";

    private static IConfigurationSection Section(string sectionName, params (string Key, string? Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.ToDictionary(pair => pair.Key, pair => pair.Value))
            .Build()
            .GetSection(sectionName);

    private static ValidateOptionsResult FormOf(params (string Key, string? Value)[] values) =>
        new ListSettingFormValidator<ValidationOptions>(Section(ValidationOptions.SectionName, values)).Validate(null, new ValidationOptions());

    private static AcmeServerHarness Harness(SettingsFileOnDisk file) =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSettingsFile(file);

    private static ValidationOptions Validation(AcmeServerHarness harness) =>
        harness.Services.GetRequiredService<IOptionsMonitor<ValidationOptions>>().CurrentValue;

    [Fact]
    public void A_list_written_as_a_plain_string_is_refused_with_the_array_form_in_the_message()
    {
        ValidateOptionsResult result = FormOf((RetryDelays, "00:00:05, 00:00:15"), ("Acme:Validation:OfferedChallengeTypes", "dns-01"));

        Assert.Equal(
            [
                "Acme:Validation:RetryDelays is a plain string, '00:00:05, 00:00:15'; write it as a JSON array, as in "
                    + "\"RetryDelays\": [\"00:00:05\",\"00:00:15\"].",
                "Acme:Validation:OfferedChallengeTypes is a plain string, 'dns-01'; write it as a JSON array, as in "
                    + "\"OfferedChallengeTypes\": [\"dns-01\"].",
            ],
            result.Failures!);
    }

    [Fact]
    public void A_list_that_is_missing_empty_an_empty_string_or_an_array_passes_the_form_check()
    {
        Assert.True(FormOf().Succeeded);
        Assert.True(FormOf((RetryDelays, string.Empty)).Succeeded);
        Assert.True(FormOf(($"{RetryDelays}:0", "00:00:05"), ($"{RetryDelays}:1", "00:00:15")).Succeeded);
        Assert.True(FormOf(("Acme:Validation:MaximumConcurrentAttempts", "3")).Succeeded);
    }

    [Fact]
    public void Every_options_type_with_a_list_setting_has_the_form_check_registered()
    {
        ServiceCollection services = new();
        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Type[] optionsTypes =
        [
            .. services
                .Select(descriptor => descriptor.ServiceType)
                .Where(type => type.IsGenericType && type.GetGenericTypeDefinition() == typeof(IConfigureOptions<>))
                .Select(type => type.GetGenericArguments()[0])
                .Distinct(),
        ];
        Type[] withLists = [.. optionsTypes.Where(type => type.GetProperties().Any(property => property.PropertyType == typeof(string[])))];

        Assert.Equal([typeof(HealthOptions), typeof(TrustedProxyOptions), typeof(ValidationOptions)], withLists.OrderBy(type => type.Name, StringComparer.Ordinal));
        Assert.All(withLists, type => Assert.Contains(
            services,
            descriptor => descriptor.ServiceType == typeof(IValidateOptions<>).MakeGenericType(type)
                && descriptor.ImplementationInstance?.GetType() == typeof(ListSettingFormValidator<>).MakeGenericType(type)));
    }

    [Fact]
    public void A_configured_array_binds_exactly_and_is_never_appended_to_a_default()
    {
        IConfiguration configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{RetryDelays}:0"] = "00:00:05",
                ["Acme:Health:PermittedReadinessCallers:0"] = "192.0.2.0/24",
            })
            .Build();
        ValidationOptions validation = new();
        HealthOptions health = new();

        configuration.GetSection(ValidationOptions.SectionName).Bind(validation);
        configuration.GetSection(HealthOptions.SectionName).Bind(health);

        Assert.Equal(["00:00:05"], validation.RetryDelays!);
        Assert.Null(validation.OfferedChallengeTypes);
        Assert.Equal(["192.0.2.0/24"], health.PermittedReadinessCallers!);
    }

    [Fact]
    public void The_readiness_callers_default_to_none_and_an_empty_list_passes_validation()
    {
        Assert.Null(new HealthOptions().PermittedReadinessCallers);
        Assert.True(new HealthOptionsValidator().Validate(null, new HealthOptions { PermittedReadinessCallers = [] }).Succeeded);
    }

    [Fact]
    public void The_readiness_callers_are_read_one_range_per_entry_a_repeated_one_and_one_in_capitals_as_written()
    {
        string[] configured = ["192.0.2.0/24", "192.0.2.0/24", "FC00::/7"];

        Assert.True(new HealthOptionsValidator().Validate(null, new HealthOptions { PermittedReadinessCallers = configured }).Succeeded);
        Assert.Equal(
            [IPNetwork.Parse("192.0.2.0/24"), IPNetwork.Parse("192.0.2.0/24"), IPNetwork.Parse("fc00::/7")],
            NetworkRangeList.Parse(configured, "Acme:Health:PermittedReadinessCallers"));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("monitoring.contoso.com")]
    public void The_readiness_callers_refuse_an_empty_or_unreadable_entry_naming_it(string entry)
    {
        ValidateOptionsResult result = new HealthOptionsValidator().Validate(null, new HealthOptions { PermittedReadinessCallers = ["192.0.2.0/24", entry] });

        Assert.Equal(
            $"Acme:Health:PermittedReadinessCallers: '{entry}' is not a CIDR range, such as '10.0.0.0/8' or 'fc00::/7'.",
            Assert.Single(result.Failures!));
    }

    [Fact]
    public void A_shorter_array_over_the_shipped_settings_file_is_the_whole_list_and_an_empty_one_the_empty_list()
    {
        using SettingsFileOnDisk shorter = new("""{ "Acme": { "Validation": { "RetryDelays": ["00:00:05"] } } }""");
        using SettingsFileOnDisk empty = new("""{ "Acme": { "Validation": { "RetryDelays": [] } } }""");
        using AcmeServerHarness withShorter = Harness(shorter);
        using AcmeServerHarness withEmpty = Harness(empty);

        Assert.Equal(["00:00:05"], Validation(withShorter).RetryDelays!);
        Assert.Equal([], Validation(withEmpty).RetryDelays!);
    }

    [Fact]
    public void A_list_written_as_a_plain_string_refuses_the_start()
    {
        using SettingsFileOnDisk file = new("""{ "Acme": { "Validation": { "PermittedConnectionTargets": "192.0.2.0/24" } } }""");
        using AcmeServerHarness harness = Harness(file);

        OptionsValidationException refused = Assert.Throws<OptionsValidationException>(harness.CreateClient);

        Assert.Equal(
            "Acme:Validation:PermittedConnectionTargets is a plain string, '192.0.2.0/24'; write it as a JSON array, as in "
                + "\"PermittedConnectionTargets\": [\"192.0.2.0/24\"].",
            Assert.Single(refused.Failures));
    }

    [Fact]
    public void A_list_saved_as_a_plain_string_keeps_the_previous_list_in_force_and_is_recorded_as_rejected()
    {
        using SettingsFileOnDisk file = new("""{ "Acme": { "Validation": { "RetryDelays": ["00:00:05"] } } }""");
        using AcmeServerHarness harness = Harness(file);
        using HttpClient client = harness.CreateClient();

        file.Save("""{ "Acme": { "Validation": { "RetryDelays": "00:00:01" } } }""");

        Assert.Equal(["00:00:05"], Validation(harness).RetryDelays!);
        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal("Acme:Validation", rejected.Field(AuditFieldNames.Section));
        Assert.Equal(
            "Acme:Validation:RetryDelays is a plain string, '00:00:01'; write it as a JSON array, as in \"RetryDelays\": [\"00:00:01\"].",
            rejected.Field(AuditFieldNames.Failures));
    }

    [Fact]
    public async Task An_offer_written_as_an_array_narrows_the_Challenge_Offer()
    {
        using SettingsFileOnDisk file = new("""{ "Acme": { "Validation": { "OfferedChallengeTypes": ["dns-01"] } } }""");
        using AcmeServerHarness harness = Harness(file);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse placed = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(
            RawJson.Strings(placed.Body, "authorizations").Single(),
            "",
            TestContext.Current.CancellationToken);

        Assert.Equal(["dns-01"], AcmeTestClient.ChallengeTypesOf(authorization.Body));
    }

    [Fact]
    public async Task Permitted_connection_targets_written_as_an_array_restrict_Validation()
    {
        // The defect this pins: the array form was skipped by the binder, and the restriction was
        // not applied, with nothing said.
        using SettingsFileOnDisk file = new("""{ "Acme": { "Validation": { "PermittedConnectionTargets": ["198.51.100.0/24"] } } }""");
        using AcmeServerHarness harness = Harness(file);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"ip","value":"192.0.2.10"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, order.StatusCode);
        Assert.Contains("'192.0.2.10' is an excluded address", order.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void A_list_is_audited_as_one_setting_with_its_items_joined()
    {
        using SettingsFileOnDisk file = new("""{ "Acme": { "Validation": { "RetryDelays": ["00:00:10"] } } }""");
        using AcmeServerHarness harness = Harness(file);
        using HttpClient client = harness.CreateClient();

        file.Save("""{ "Acme": { "Validation": { "RetryDelays": ["00:00:05", "00:00:15"] } } }""");

        Assert.Contains("Validation:RetryDelays=00:00:10;", harness.AuditSink.One(AuditEvents.ServiceStarted).Field(AuditFieldNames.Configuration), StringComparison.Ordinal);
        Assert.Equal(
            "Acme:Validation:RetryDelays: '00:00:10' -> '00:00:05,00:00:15'",
            harness.AuditSink.One(AuditEvents.ConfigurationReloaded).Field(AuditFieldNames.Changes));
    }
}
