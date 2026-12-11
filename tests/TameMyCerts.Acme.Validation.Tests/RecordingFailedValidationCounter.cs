using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

internal sealed class RecordingFailedValidationCounter : IFailedValidationCounter
{
    public List<(string AccountId, Identifier Identifier)> Counted { get; } = [];

    public void Count(string accountId, Identifier identifier) => Counted.Add((accountId, identifier));
}
