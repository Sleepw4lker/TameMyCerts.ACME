using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// A Profile's URL gives back exactly the name it was built from, whatever characters the
/// Certificate Template's <c>cn</c> holds and wherever the ACME Server is hosted, and the routed
/// name is used whenever the host gives no request target in the form the URL has.
/// </summary>
public sealed class ProfileUrlTests
{
    private const string Routed = "routed";

    [Theory]
    [InlineData("AcmeWebServer")]
    [InlineData("A/B")]
    [InlineData("A%2FB")]
    [InlineData("A%252FB")]
    [InlineData("100%")]
    [InlineData("Why?Not")]
    [InlineData("Number#1")]
    [InlineData("A+B &C")]
    [InlineData("Zertifikat für Webserver")]
    [InlineData("ウェブサーバー")]
    public void Gives_back_the_name_it_was_built_from(string name)
    {
        AcmeUrls urls = new(Options.Create(new AcmeServerOptions { BaseUrl = "https://acme.example.test/tenant/" }));
        Uri url = new(urls.Profile(name));

        Assert.Equal(name, AcmeUrls.ProfileName(Routed, url.PathAndQuery, "/tenant"));
        Assert.Equal(name, AcmeUrls.ProfileName(Routed, url.PathAndQuery + "?view=a/b", "/tenant"));
        Assert.Equal(name, AcmeUrls.ProfileName(Routed, url.PathAndQuery + "/", "/tenant"));
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("https://acme.example.test/profiles/A%2FB", "")]
    [InlineData("/profiles/A%2FB", "/tenant")]
    [InlineData("/elsewhere/A%2FB", "")]
    public void Takes_the_routed_name_when_the_request_target_is_not_in_the_form_of_a_Profile_URL(string requestTarget, string pathBase)
    {
        string name = AcmeUrls.ProfileName(Routed, requestTarget, pathBase);

        Assert.Equal(Routed, name);
    }
}
