using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for Event Tracing for Windows: keeps what the sink writes, as the descriptor and the
/// payload bytes it hands the adapter, and answers with the status and the listening the test sets.
/// </summary>
internal sealed class FakeAuditEventTransport : IAuditEventTransport
{
    private readonly List<(AuditEventDescriptor Descriptor, byte[] Payload)> _written = [];

    public bool Listening { get; set; } = true;

    public uint Status { get; set; }

    public IReadOnlyList<(AuditEventDescriptor Descriptor, byte[] Payload)> Written => _written;

    public bool IsEnabled(AuditEventDescriptor descriptor) => Listening;

    public uint Write(AuditEventDescriptor descriptor, byte[] payload)
    {
        _written.Add((descriptor, payload));

        return Status;
    }
}
