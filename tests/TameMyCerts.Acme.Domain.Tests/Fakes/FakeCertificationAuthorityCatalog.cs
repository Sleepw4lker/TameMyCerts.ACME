using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Tests.Fakes;

internal sealed class FakeCertificationAuthorityCatalog : ICertificationAuthorityCatalog
{
    public IReadOnlyList<CertificationAuthority> CertificationAuthorities { get; set; } = [];
}
