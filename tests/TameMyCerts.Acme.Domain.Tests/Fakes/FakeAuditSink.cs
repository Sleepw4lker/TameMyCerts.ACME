using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Tests.Fakes;

internal sealed class FakeAuditSink : IAuditSink
{
    private readonly List<AuditEvent> _written = [];

    /// <summary>Set to make writes fail: every write, or only the event with <see cref="ThrowOnWriteOf"/>'s identifier.</summary>
    public Exception? ThrowOnWrite { get; set; }

    public int? ThrowOnWriteOf { get; set; }

    public int Attempts { get; private set; }

    public IReadOnlyList<AuditEvent> Written => _written;

    public void Write(AuditEvent auditEvent)
    {
        Attempts++;

        if (ThrowOnWrite is not null && (ThrowOnWriteOf is null || ThrowOnWriteOf == auditEvent.Id))
        {
            throw ThrowOnWrite;
        }

        _written.Add(auditEvent);
    }
}
