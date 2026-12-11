using System.Diagnostics.Tracing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Auditing;

// Two verbs:
//
//   manifest <path>        writes the manifest the ACME Server's provider generates for itself,
//                          naming the resource library at its default installation path.
//   write-probe <marker>   writes one ServiceStarted event through the real Event Log sink, with
//                          the marker as its correlation identifier, for a test to read back.
//   write-all <marker>     writes every event the provider declares through the real sink of its
//                          channel (Audit Events to /Operational, Admin Events to /Admin), each
//                          string field holding its own name, each number a known value, and the
//                          marker as the correlation identifier, for a test to read back.

if (args is ["manifest", string manifestPath])
{
    string manifest = AuditChannelManifest.Generate(AuditChannel.DefaultResourceLibraryPath);
    File.WriteAllText(manifestPath, manifest);
    Console.WriteLine($"Wrote {manifestPath}");

    return 0;
}

if (args is ["write-probe", string marker])
{
    using EtwAuditEventTransport transport = new();
    EventLogAuditSink sink = new(transport);

    sink.Write(AuditEvents.ServiceStartedEvent(
        AuditEnvelope.ForService(marker),
        "probe",
        "probe",
        "probe",
        publishedTemplateCount: 0));
    Console.WriteLine($"Wrote a probe event with correlation identifier {marker} to {AuditChannel.ChannelName}.");

    return 0;
}

if (args is ["write-all", string allMarker])
{
    using EtwAuditEventTransport transport = new();
    EventLogAuditSink sink = new(transport);
    EventLogAdminEventSink adminSink = new(transport);

    foreach (AuditChannelEvent declared in AuditChannelSchema.Events)
    {
        AuditField[] fields = [.. declared.FieldNames.Select((name, index) => new AuditField(name, index == 0 ? allMarker : SampleValue(declared.FieldTypes[index], name)))];

        if (declared.Channel == EventChannel.Admin)
        {
            adminSink.Write(new AdminEvent(
                declared.Id,
                declared.Name,
                declared.Level switch
                {
                    EventLevel.Error => AdminEventLevel.Error,
                    EventLevel.Warning => AdminEventLevel.Warning,
                    _ => AdminEventLevel.Information,
                },
                fields));

            continue;
        }

        sink.Write(new AuditEvent(
            declared.Id,
            declared.Name,
            declared.Level switch
            {
                EventLevel.Error => AuditEventSeverity.Error,
                EventLevel.Warning => AuditEventSeverity.Warning,
                _ => AuditEventSeverity.Informational,
            },
            fields));
    }

    Console.WriteLine(
        $"Wrote {AuditChannelSchema.In(EventChannel.Operational).Count} events to {AuditChannel.ChannelName} and " +
        $"{AuditChannelSchema.In(EventChannel.Admin).Count} to {AuditChannel.AdminChannelName}, with correlation identifier {allMarker}.");

    return 0;
}

Console.Error.WriteLine("Usage: AuditChannelTool manifest <path> | write-probe <marker> | write-all <marker>");

return 2;

// The value a field is written with: a string is its own name, so that a field decoded out of
// order or from the wrong offset is visible; a number is one a reader recognises.
static string SampleValue(Type type, string name) =>
    type == typeof(int) ? "7"
    : type == typeof(long) ? "1234567890123"
    : type == typeof(double) ? "42.5"
    : name;
