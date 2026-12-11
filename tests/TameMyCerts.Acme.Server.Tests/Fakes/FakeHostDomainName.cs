using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>Stands in for the DNS domain the host is a member of: none, unless a test joins it to one.</summary>
public sealed class FakeHostDomainName : IHostDomainName
{
    public string? DomainName { get; set; }
}
