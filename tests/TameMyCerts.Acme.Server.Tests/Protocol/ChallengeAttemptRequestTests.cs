using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// The payload of a Challenge response as the endpoint judges it. What it refuses for a
/// <c>dns-persist-01</c> response carrying <c>ancestorDomain</c> is pinned end to end; this pins the
/// contract of the call itself.
/// </summary>
public sealed class ChallengeAttemptRequestTests
{
    [Fact]
    public void No_Challenge_to_judge_the_response_for_is_the_caller_s_error()
    {
        Assert.Throws<ArgumentNullException>(() => new ChallengeAttemptRequest().Refusal(null!));
    }
}
