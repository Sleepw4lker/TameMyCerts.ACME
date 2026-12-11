using System.Net;
using Microsoft.AspNetCore.Http;
using TameMyCerts.Acme.Server.Middleware;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// The caller the Diagnostic Log names when a middleware refuses or fails a request: the address in
/// the form the Audit Events record it, or a word that cannot be mistaken for one.
/// </summary>
public sealed class CallerNameTests
{
    [Theory]
    [InlineData("::ffff:192.0.2.10", "192.0.2.10")]
    [InlineData("2001:db8::10", "2001:db8::10")]
    [InlineData(null, "unknown")]
    public void A_caller_is_named_by_its_canonical_address_or_as_unknown(string? remote, string named)
    {
        DefaultHttpContext context = new();
        context.Connection.RemoteIpAddress = remote is null ? null : IPAddress.Parse(remote);

        Assert.Equal(named, CallerName.Of(context));
    }
}
