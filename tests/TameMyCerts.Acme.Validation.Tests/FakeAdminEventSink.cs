using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Stands in for the Admin channel. Admin Events are external behaviour and are asserted, after the
/// flood control has decided what is due, as an administrator would read them.
/// </summary>
public sealed class FakeAdminEventSink : IAdminEventSink
{
    private readonly List<AdminEvent> _written = [];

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

    /// <summary>Every event of one kind, in the order written.</summary>
    public IReadOnlyList<AdminEvent> Of(AdminEventDefinition definition) =>
        [.. Written.Where(adminEvent => adminEvent.Id == definition.Id)];

    public void Write(AdminEvent adminEvent)
    {
        lock (_written)
        {
            _written.Add(adminEvent);
        }
    }
}
