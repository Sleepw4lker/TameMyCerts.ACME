using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

internal sealed class FakeAuditSink : IAuditSink
{
    public List<AuditEvent> Written { get; } = [];

    public void Write(AuditEvent auditEvent) => Written.Add(auditEvent);
}
