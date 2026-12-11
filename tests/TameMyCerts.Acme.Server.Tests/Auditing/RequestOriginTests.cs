using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// Who asked: work that no request started names no address and no client, rather than a
/// placeholder an administrator could mistake for one.
/// </summary>
public sealed class RequestOriginTests
{
    [Fact]
    public void No_request_has_an_empty_source_address_and_an_empty_user_agent()
    {
        RequestOrigin origin = RequestOrigin.None;

        Assert.Equal(string.Empty, origin.SourceAddress);
        Assert.Equal(string.Empty, origin.UserAgent);
    }
}
