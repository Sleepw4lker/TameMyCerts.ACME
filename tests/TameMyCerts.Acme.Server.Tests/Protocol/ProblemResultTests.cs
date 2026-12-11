using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>The problem document result at the edge the hosted application does not reach.</summary>
public sealed class ProblemResultTests
{
    [Fact]
    public async Task A_problem_document_refuses_to_be_written_without_a_request()
    {
        Microsoft.AspNetCore.Http.IResult result = AcmeResults.Problem(AcmeProblem.Malformed("Not a JWS."));

        await Assert.ThrowsAsync<ArgumentNullException>(() => result.ExecuteAsync(null!));
    }
}
