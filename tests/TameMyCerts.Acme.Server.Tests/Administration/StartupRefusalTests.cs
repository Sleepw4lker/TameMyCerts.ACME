using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Server.Hosting;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// A refused start is Admin Event 6303 in its own words, written where the cause is known, rather
/// than only the ASP.NET Core Module's generic 500.30 (ADR 0009).
/// </summary>
public sealed class StartupRefusalTests
{
    private static AdminEvent RefusalOf(AcmeServerHarness harness)
    {
        AdminEvent refusal = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ServiceStartRefused));
        Assert.Equal(AdminEventLevel.Error, refusal.Level);
        Assert.Equal("-", refusal.Field(AdminFieldNames.CorrelationId));

        return refusal;
    }

    [Fact]
    public void A_refused_setting_is_written_with_what_was_refused()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithList("Acme:Validation:PermittedQueryTargets", "10.1/16");

        OptionsValidationException failure = Assert.Throws<OptionsValidationException>(harness.CreateClient);

        AdminEvent refusal = RefusalOf(harness);
        Assert.Equal(nameof(StartupRefusalCause.SettingRefused), refusal.Field(AdminFieldNames.Cause));
        Assert.Equal(failure.Message, refusal.Field(AdminFieldNames.Reason));
    }

    [Fact]
    public void A_database_carrying_another_schema_is_written_as_the_mismatch()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithSchemaRecordedAs();

        InvalidOperationException failure = Assert.Throws<InvalidOperationException>(harness.CreateClient);

        AdminEvent refusal = RefusalOf(harness);
        Assert.Equal(nameof(StartupRefusalCause.DatabaseSchemaMismatch), refusal.Field(AdminFieldNames.Cause));
        Assert.Equal(failure.Message, refusal.Field(AdminFieldNames.Reason));
    }

    [Fact]
    public void A_start_that_succeeds_writes_no_refusal()
    {
        using AcmeServerHarness harness = new();
        using HttpClient client = harness.CreateClient();

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.ServiceStartRefused));
    }
}
