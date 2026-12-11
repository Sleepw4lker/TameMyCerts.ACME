using System.Text.Json;
using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// How one thing the ACME Server depends on is faring, and — as the worst of them — how the ACME
/// Server itself is.
/// </summary>
/// <remarks>
/// Three states, ordered by severity, so that the report's overall state is the worst of its
/// parts. A measurement nobody has taken yet — the database's size, a Certification Authority's
/// reachability — is <see cref="Degraded"/> rather than a fourth state: it is not known to be
/// working, which is what degraded means to whoever is watching, and the detail says so in words.
/// A sink nothing has been written through is different, and healthy: it is not an unread
/// measurement but a write that has not failed, and a freshly started ACME Server must not report
/// itself degraded for the want of something to log.
/// </remarks>
public enum HealthState
{
    /// <summary>Working.</summary>
    Healthy,

    /// <summary>Working less well than it should, or not known to be working. The ACME Server still serves.</summary>
    Degraded,

    /// <summary>Not working, and nothing the ACME Server does depends on it any less for that.</summary>
    Unhealthy,
}

/// <summary>
/// Writes a <see cref="HealthState"/> as the lowercase word monitoring matches on, the same way
/// every other state on the wire is spelled.
/// </summary>
public sealed class HealthStateConverter : JsonConverter<HealthState>
{
    /// <summary>Not supported: the report is only ever written.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override HealthState Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        throw new NotSupportedException("The Readiness Report is written by the ACME Server and never read back by it.");

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, HealthState value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.ToWireName());
}
