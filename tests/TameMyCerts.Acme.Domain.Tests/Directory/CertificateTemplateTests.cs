using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>
/// What every Certificate Template carries, however it is built. Discovery skips a template whose
/// directory object holds no OID (ADR 0115), so a template without one is a programming error.
/// </summary>
public sealed class CertificateTemplateTests
{
    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void A_template_without_an_OID_is_refused_when_built_and_when_copied(string oid)
    {
        CertificateTemplate template = TestTemplates.Servable();

        Assert.Equal("Oid", Assert.Throws<ArgumentException>(() => new CertificateTemplate(
            template.Name,
            oid,
            template.DisplayName,
            template.EnrollPermitted,
            template.IsOfflineTemplate,
            template.RequiresManagerApproval,
            template.MajorRevision,
            template.OverlapPeriod,
            template.SchemaVersion,
            template.UsesLegacyProvider,
            template.IsCertificationAuthorityTemplate,
            template.ExtendedKeyUsages,
            template.Key,
            template.RequestAgentSignature,
            template.SupersededTemplates)).ParamName);
        Assert.Equal("Oid", Assert.Throws<ArgumentException>(() => template with { Oid = oid }).ParamName);
    }

    [Fact]
    public void A_template_keeps_the_OID_it_was_built_or_copied_with()
    {
        CertificateTemplate template = TestTemplates.Servable("AcmeWebServer");

        Assert.Equal(TestOids.For("AcmeWebServer"), template.Oid);
        Assert.Equal("1.3.6.1.4.1.311.21.8.1.2", (template with { Oid = "1.3.6.1.4.1.311.21.8.1.2" }).Oid);
    }
}
