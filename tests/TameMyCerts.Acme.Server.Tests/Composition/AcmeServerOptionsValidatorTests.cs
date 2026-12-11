using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Composition;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// The ACME Server's own section, judged at startup: a deployment that can serve passes, and
/// what it cannot serve from is refused naming the setting (the refusals are in StartupTests).
/// </summary>
public sealed class AcmeServerOptionsValidatorTests
{
    [Fact]
    public void A_deployment_that_can_serve_is_accepted()
    {
        ValidateOptionsResult result = new AcmeServerOptionsValidator().Validate(null, new AcmeServerOptions
        {
            BaseUrl = "https://acme.contoso.com/",
            ConnectionString = "Server=(local);Database=TameMyCertsAcme;Integrated Security=true;Encrypt=true",
            TermsOfServiceUrl = "https://acme.contoso.com/terms",
            PrivacyPolicyUrl = "https://acme.contoso.com/privacy",
        });

        Assert.True(result.Succeeded);
        Assert.False(result.Failed);
    }
}
