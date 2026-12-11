using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Tests.Auditing;

/// <summary>
/// The envelope of an Audit Event: each kind of event fills the fields it concerns and leaves
/// every other one empty, so that the channel never carries a value the event is not about.
/// </summary>
public sealed class AuditEnvelopeTests
{
    [Fact]
    public void An_event_of_the_ACME_Server_itself_names_no_Certification_Authority_no_Certificate_Template_and_no_Account()
    {
        Assert.Equal(
            new AuditEnvelope("c1", string.Empty, string.Empty, string.Empty, string.Empty, string.Empty),
            AuditEnvelope.ForService("c1"));
    }

    [Fact]
    public void An_event_about_a_Certification_Authority_names_no_Certificate_Template_and_no_Account()
    {
        Assert.Equal(
            new AuditEnvelope("c1", "CA01\\Contoso CA", string.Empty, string.Empty, string.Empty, string.Empty),
            AuditEnvelope.ForCertificationAuthority("c1", "CA01\\Contoso CA"));
    }

    [Fact]
    public void An_event_about_an_Account_names_no_Certification_Authority_and_no_Certificate_Template()
    {
        Assert.Equal(
            new AuditEnvelope("c1", string.Empty, string.Empty, string.Empty, "thumbprint", "acct1"),
            AuditEnvelope.ForAccount("c1", "thumbprint", "acct1"));
    }
}
