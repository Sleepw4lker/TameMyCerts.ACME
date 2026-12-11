using System.Security.Principal;
using TameMyCerts.Acme.DirectoryServices.Ports;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Fakes;

internal sealed class FakeEnrollmentIdentityToken : IEnrollmentIdentityToken
{
    public const string Sid = "S-1-5-21-1000-2000-3000-1105";

    public IReadOnlySet<SecurityIdentifier> SecurityIdentifiers { get; } = new HashSet<SecurityIdentifier>
    {
        new(Sid),
        new("S-1-1-0"),
        new("S-1-5-11"),
    };
}
