using System.Security.Principal;
using TameMyCerts.Acme.DirectoryServices.Discovery;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// The directory's answer to "Who am I?" is what the Enroll check is evaluated as, so the answer has
/// to be read exactly as Active Directory writes it, with the domain kept: a name alone does not
/// identify one principal in a forest of several domains.
/// </summary>
public sealed class WhoAmIAuthorizationIdTests
{
    [Fact]
    public void A_domain_and_account_name_is_kept_whole_and_carries_no_SID_of_its_own()
    {
        bool parsed = WhoAmIAuthorizationId.TryParse(@"u:CONTOSO\ACME01$", out string? accountName, out SecurityIdentifier? sid);

        Assert.True(parsed);
        Assert.Equal(@"CONTOSO\ACME01$", accountName);
        Assert.Null(sid);
    }

    [Fact]
    public void A_SID_is_taken_as_the_principal_and_as_its_name()
    {
        bool parsed = WhoAmIAuthorizationId.TryParse("u:S-1-5-21-1-2-3-1105", out string? accountName, out SecurityIdentifier? sid);

        Assert.True(parsed);
        Assert.Equal("S-1-5-21-1-2-3-1105", accountName);
        Assert.Equal(new SecurityIdentifier("S-1-5-21-1-2-3-1105"), sid);
    }

    [Theory]
    [InlineData("")]
    [InlineData("u:")]
    [InlineData(@"u:CONTOSO\")]
    [InlineData(@"u:\acme-gmsa$")]
    [InlineData("u:acme-gmsa$")]
    [InlineData("dn:CN=Service,DC=contoso,DC=com")]
    [InlineData("u:S-1-not-a-sid")]
    public void An_answer_naming_no_Windows_security_principal_by_domain_and_name_or_SID_is_refused(string authorizationId)
    {
        Assert.False(WhoAmIAuthorizationId.TryParse(authorizationId, out string? accountName, out SecurityIdentifier? sid));
        Assert.Null(accountName);
        Assert.Null(sid);
    }
}
