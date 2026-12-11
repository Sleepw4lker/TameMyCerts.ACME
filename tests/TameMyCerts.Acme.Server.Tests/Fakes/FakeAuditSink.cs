using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for the Windows Event Log channel. Audit Events are external behaviour and are
/// asserted; Diagnostic Log content never is.
/// </summary>
public sealed class FakeAuditSink : IAuditSink
{
    private readonly List<AuditEvent> _written = [];

    /// <summary>Set to make the sink fail, which must never fail the operation being audited.</summary>
    public Exception? ThrowOnWrite { get; set; }

    public IReadOnlyList<AuditEvent> Written
    {
        get
        {
            lock (_written)
            {
                return [.. _written];
            }
        }
    }

    /// <summary>Every event of one kind, in the order written.</summary>
    public IReadOnlyList<AuditEvent> Of(AuditEventDefinition definition) =>
        [.. Written.Where(auditEvent => auditEvent.Id == definition.Id)];

    /// <summary>The one event of that kind; fails when there is none or more than one.</summary>
    public AuditEvent One(AuditEventDefinition definition) => Assert.Single(Of(definition));

    public void Write(AuditEvent auditEvent)
    {
        if (ThrowOnWrite is not null)
        {
            throw ThrowOnWrite;
        }

        lock (_written)
        {
            _written.Add(auditEvent);
        }
    }
}
