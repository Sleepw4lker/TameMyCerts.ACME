using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Tests.Fakes;

/// <summary>Stands in for the Admin channel: keeps what it is handed, or refuses it.</summary>
internal sealed class FakeAdminEventSink : IAdminEventSink
{
    /// <summary>Set to make every write fail.</summary>
    public Exception? ThrowOnWrite { get; set; }

    /// <summary>Every event written, in order.</summary>
    public List<AdminEvent> Written { get; } = [];

    /// <summary>How many writes were attempted, the refused ones included.</summary>
    public int Attempts { get; private set; }

    public void Write(AdminEvent adminEvent)
    {
        Attempts++;

        if (ThrowOnWrite is not null)
        {
            throw ThrowOnWrite;
        }

        Written.Add(adminEvent);
    }
}
