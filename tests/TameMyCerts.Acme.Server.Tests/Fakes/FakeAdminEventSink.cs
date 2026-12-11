using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for the Admin channel. Admin Events are external behaviour and are asserted, after the
/// flood control has decided what is due, as an administrator would read them.
/// </summary>
public sealed class FakeAdminEventSink : IAdminEventSink
{
    private readonly List<AdminEvent> _written = [];
    private readonly List<AdminEvent> _refused = [];

    /// <summary>Set to make the sink fail, which must never fail the operation that raised the event.</summary>
    public Exception? ThrowOnWrite { get; set; }

    public IReadOnlyList<AdminEvent> Written
    {
        get
        {
            lock (_written)
            {
                return [.. _written];
            }
        }
    }

    /// <summary>Every event the sink refused while <see cref="ThrowOnWrite"/> was set, in the order tried.</summary>
    public IReadOnlyList<AdminEvent> Refused
    {
        get
        {
            lock (_written)
            {
                return [.. _refused];
            }
        }
    }

    /// <summary>Every event of one kind, in the order written.</summary>
    public IReadOnlyList<AdminEvent> Of(AdminEventDefinition definition) =>
        [.. Written.Where(adminEvent => adminEvent.Id == definition.Id)];

    public void Write(AdminEvent adminEvent)
    {
        if (ThrowOnWrite is not null)
        {
            lock (_written)
            {
                _refused.Add(adminEvent);
            }

            throw ThrowOnWrite;
        }

        lock (_written)
        {
            _written.Add(adminEvent);
        }
    }
}
