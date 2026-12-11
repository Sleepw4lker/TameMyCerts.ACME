using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// The request attributes the ACME Server adds to a submission (ADR 0087), and above all that no
/// value a client controls can start an attribute of its own.
/// </summary>
public sealed class RequestAttributeEntryTests
{
    [Fact]
    public void A_User_Agent_that_tries_to_inject_attributes_stays_inside_its_own_line()
    {
        // ESC6: on a CA with EDITF_ATTRIBUTESUBJECTALTNAME2 an attribute line "san:upn=…" becomes a
        // subject alternative name, and "ExpirationDate:…" sets the validity. Every kind of line
        // break must be gone before the value is sent.
        string hostile = "curl/8.0\nsan:upn=admin@contoso.com\r\nExpirationDate:+5y\rCertificateTemplate:User\u0085san:dns=evil\u2028san:dns=evil2\u2029x\0y\u001b";
        CertificateSubmission submission = new(
            @"ca.contoso.com\CONTOSO-CA",
            "AcmeWebServer",
            [0x30],
            Attributes:
            [
                RequestAttributeEntry.Of(RequestAttributeNames.ClientUserAgent, hostile),
                RequestAttributeEntry.Of(RequestAttributeNames.Account, "https://acme.contoso.com/acme/account/1"),
            ]);

        string[] lines = submission.RenderAttributes().Split('\n');

        Assert.Equal(3, lines.Length);
        Assert.Equal("CertificateTemplate:AcmeWebServer", lines[0]);
        Assert.StartsWith("TmcAcmeClientUserAgent:curl/8.0 san:upn=admin@contoso.com", lines[1], StringComparison.Ordinal);
        Assert.Equal("TmcAcmeAccount:https://acme.contoso.com/acme/account/1", lines[2]);
        Assert.DoesNotContain('\r', submission.RenderAttributes());
        Assert.DoesNotContain(lines, line => line.StartsWith("san:", StringComparison.Ordinal) || line.StartsWith("ExpirationDate:", StringComparison.Ordinal));
    }

    [Fact]
    public void A_submission_without_attributes_sends_the_Certificate_Template_alone()
    {
        Assert.Equal(
            "CertificateTemplate:AcmeWebServer",
            new CertificateSubmission("ca", "AcmeWebServer", [0x30]).RenderAttributes());
    }

    [Fact]
    public void Control_characters_and_line_separators_become_spaces()
    {
        Assert.Equal("a b c d e f g", RequestAttributeEntry.Sanitize("a\nb\rc\td\u0085e\u2028f\u2029g"));
    }

    [Fact]
    public void A_value_that_is_missing_or_empty_is_sent_as_none()
    {
        Assert.Equal("(none)", RequestAttributeEntry.Sanitize(null));
        Assert.Equal("(none)", RequestAttributeEntry.Sanitize(string.Empty));
    }

    [Fact]
    public void A_value_at_the_limit_is_sent_whole()
    {
        string value = new('x', RequestAttributeEntry.MaximumValueLength);

        Assert.Equal(value, RequestAttributeEntry.Sanitize(value));
    }

    [Fact]
    public void A_longer_value_is_cut_and_marked_as_truncated()
    {
        string sanitized = RequestAttributeEntry.Sanitize(new string('x', 1000));

        Assert.Equal(RequestAttributeEntry.MaximumValueLength, sanitized.Length);
        Assert.EndsWith("...", sanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void A_cut_never_splits_a_surrogate_pair()
    {
        // The pair starts exactly where the cut falls.
        string value = new string('x', RequestAttributeEntry.MaximumValueLength - 4) + "\U0001F600" + new string('y', 50);

        string sanitized = RequestAttributeEntry.Sanitize(value);

        Assert.Equal(RequestAttributeEntry.MaximumValueLength - 1, sanitized.Length);
        Assert.False(char.IsHighSurrogate(sanitized[^4]));
        Assert.EndsWith("...", sanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void An_attribute_is_a_name_and_its_value_on_one_line()
    {
        var entry = RequestAttributeEntry.Of(RequestAttributeNames.ServerVersion, "1.0.0");

        Assert.Equal("TmcAcmeServerVersion", entry.Name);
        Assert.Equal("1.0.0", entry.Value);
        Assert.Equal("TmcAcmeServerVersion:1.0.0", entry.Line);
    }
}
