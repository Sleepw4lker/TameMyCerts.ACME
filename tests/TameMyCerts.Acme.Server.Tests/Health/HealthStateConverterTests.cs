using System.Text.Json;
using TameMyCerts.Acme.Server.Health;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>A health state is written as its word on the wire and never read back.</summary>
public sealed class HealthStateConverterTests
{
    [Fact]
    public void A_health_state_is_never_read_back_because_the_report_is_only_ever_written()
    {
        Utf8JsonReader reader = new("\"healthy\""u8);
        reader.Read();
        NotSupportedException? refused = null;

        try
        {
            new HealthStateConverter().Read(ref reader, typeof(HealthState), JsonSerializerOptions.Default);
        }
        catch (NotSupportedException exception)
        {
            refused = exception;
        }

        Assert.Equal("The Readiness Report is written by the ACME Server and never read back by it.", refused?.Message);
    }
}
