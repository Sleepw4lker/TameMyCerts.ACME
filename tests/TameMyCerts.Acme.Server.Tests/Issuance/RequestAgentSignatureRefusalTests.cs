using TameMyCerts.Acme.Server.Issuance;

namespace TameMyCerts.Acme.Server.Tests.Issuance;

/// <summary>
/// What is added to the Certification Authority's own words when it refuses a submission over the
/// signature on it.
/// </summary>
/// <remarks>
/// The CA's message arrives in the CA's locale, so it cannot be matched on. The status behind it is
/// the same number everywhere, and each of these means exactly one misconfiguration.
/// </remarks>
public sealed class RequestAgentSignatureRefusalTests
{
    [Fact]
    public void A_template_demanding_a_signature_that_got_none_names_both_sides_that_can_lag()
    {
        string explanation = RequestAgentSignatureRefusal.Explain(unchecked((int)0x80094809));

        Assert.Contains("requires an authorized signature for this Certificate Template, and this submission carried none", explanation);
        Assert.Contains("the ACME Server lags the Certification Authority", explanation);
        Assert.Contains("next discovery refresh", explanation);
        Assert.Contains("the Certification Authority lags the directory", explanation);
        Assert.Contains("certutil -pulse", explanation);
        Assert.Equal(
            " The Certification Authority requires an authorized signature for this Certificate Template, and this submission " +
            "carried none. Either the ACME Server lags the Certification Authority: it had not yet read that requirement, or " +
            "holds no Request Agent Certificate able to meet it, and it reads the template again at the next discovery refresh. " +
            "Or the Certification Authority lags the directory: the requirement was removed from the template, and the " +
            "Certification Authority still enforces its older copy until it refreshes its template cache (certutil -pulse on " +
            "it, or a restart of its certificate service).",
            explanation);
    }

    [Fact]
    public void A_count_mismatch_says_one_signature_is_all_there_can_be()
    {
        Assert.Equal(
            " The Certificate Template requires more than one authorized signature. A submission from this ACME Server " +
            "carries one, so this template cannot be served until the number required is one.",
            RequestAgentSignatureRefusal.Explain(unchecked((int)0x8009480A)));
    }

    [Fact]
    public void A_rejected_signer_points_at_the_policies_the_template_demands_of_one()
    {
        Assert.Equal(
            " The Request Agent Certificate that signed does not carry the policies the Certificate Template requires of a " +
            "signature. Check the policy required in the signature on the template's issuance requirements against the " +
            "certificate's application and issuance policies.",
            RequestAgentSignatureRefusal.Explain(unchecked((int)0x8009480B)));
    }

    [Theory]
    [InlineData(0x800B0101)]
    [InlineData(0x800B0109)]
    [InlineData(0x800B0112)]
    [InlineData(0x800BFFFF)]
    public void Any_certificate_failure_is_one_case_rather_than_a_guessed_list_of_codes(long lastStatus)
    {
        // Which of these a Certification Authority can produce while verifying a signer is not
        // documented anywhere. "Time-valid and trusted" covers every one of them, and advice
        // attached to a code that never arrives is worse than none.
        string explanation = RequestAgentSignatureRefusal.Explain(unchecked((int)lastStatus));

        Assert.Contains("could not verify the Request Agent Certificate", explanation);
        Assert.Contains("validity period", explanation);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(0x80094800)]
    [InlineData(0x80070005)]
    public void A_refusal_about_anything_else_is_left_to_the_Certification_Authoritys_own_words(long lastStatus)
    {
        Assert.Empty(RequestAgentSignatureRefusal.Explain(unchecked((int)lastStatus)));
    }
}
