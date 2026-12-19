using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.CertificationAuthority.Interop;
using TameMyCerts.Acme.CertificationAuthority.Tests.Fakes;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.CertificationAuthority.Tests;

/// <summary>
/// The port onto ADCS, as implemented over the COM seam: what the ACME Server makes of what ADCS
/// says. ADCS is the fake; the translation is what is under test.
/// </summary>
public sealed class CertificationAuthorityClientTests
{
    private const string ConfigurationString = "ca01.contoso.com\\Contoso Issuing CA";

    /// <summary>
    /// A CA common name of 56 characters whose sanitized name, each umlaut written as <c>!xxxx</c>,
    /// is 68: longer than a <c>cn</c> holds, so its sanitized short name is another.
    /// </summary>
    private const string LongSanitizedName = "Contoso Zertifizierungsstelle f!00fcr Ger!00e4te und Dienste S!00fcd";

    /// <summary>The sanitized name truncated and given a hash, at the 64 characters a <c>cn</c> holds.</summary>
    private const string LongSanitizedShortName = "Contoso Zertifizierungsstelle f!00fcr Ger!00e4te und Diens-12345";

    private const string LongConfigurationString = "ca03.contoso.com\\Contoso Zertifizierungsstelle f\u00fcr Ger\u00e4te und Dienste S\u00fcd";

    private readonly FakeCertificationAuthorityInterop _interop = new();
    private readonly RecordingLogger<CertificationAuthorityClient> _logger = new();
    private readonly CertificationAuthorityClient _client;

    public CertificationAuthorityClientTests()
    {
        _client = new CertificationAuthorityClient(_interop, _logger);
    }

    [Fact]
    public async Task Finds_the_configuration_string_by_the_sanitized_name_discovery_knows_the_CA_by()
    {
        // A Certification Authority is addressed by the cn of its pKIEnrollmentService
        // object, which is the sanitized name. The configuration string carries the display name,
        // which may differ, so the match is on the sanitized one.
        _interop.Configurations.Add(new CertificationAuthorityConfiguration(
            "Contoso-Root-CA", "root.contoso.com\\Contoso Root CA"));
        _interop.Configurations.Add(new CertificationAuthorityConfiguration(
            "Contoso-Issuing-CA", ConfigurationString));

        string configurationString = await _client.GetConfigurationStringAsync(
            "contoso-issuing-ca",
            TestContext.Current.CancellationToken);

        Assert.Equal(ConfigurationString, configurationString);
    }

    [Fact]
    public async Task Names_a_Certification_Authority_ADCS_does_not_enumerate()
    {
        _interop.Configurations.Add(new CertificationAuthorityConfiguration(
            "Contoso-Root-CA", "root.contoso.com\\Contoso Root CA"));
        _interop.Configurations.Add(new CertificationAuthorityConfiguration(
            "Contoso-Policy-CA", "policy.contoso.com\\Contoso Policy CA"));

        InvalidOperationException failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _client.GetConfigurationStringAsync("Contoso-Issuing-CA", TestContext.Current.CancellationToken));

        Assert.Equal(
            "Certification Authority 'Contoso-Issuing-CA' is not among those ADCS enumerates for this forest " +
            "(Contoso-Root-CA, Contoso-Policy-CA). Its enrollment service object exists in the directory, since discovery found it; " +
            "check that this host is a member of the same forest and can reach a domain controller.",
            failure.Message);
    }

    [Fact]
    public async Task Reads_the_configuration_string_from_the_last_enumeration_rather_than_enumerating_again()
    {
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso-Issuing-CA", ConfigurationString));

        for (int attempt = 0; attempt < 10; attempt++)
        {
            Assert.Equal(
                ConfigurationString,
                await _client.GetConfigurationStringAsync("Contoso-Issuing-CA", TestContext.Current.CancellationToken));
        }

        Assert.Equal(1, _interop.Enumerations);
    }

    [Fact]
    public async Task A_refresh_makes_the_following_lookups_cost_no_enumeration()
    {
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso-Issuing-CA", ConfigurationString));

        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);
        await _client.GetConfigurationStringAsync("Contoso-Issuing-CA", TestContext.Current.CancellationToken);
        await _client.GetConfigurationStringAsync("contoso-issuing-ca", TestContext.Current.CancellationToken);

        Assert.Equal(1, _interop.Enumerations);
    }

    [Fact]
    public async Task A_Certification_Authority_added_since_the_last_enumeration_is_resolved_by_one_more()
    {
        _interop.Configurations.Add(new CertificationAuthorityConfiguration(
            "Contoso-Root-CA", "root.contoso.com\\Contoso Root CA"));
        await _client.GetConfigurationStringAsync("Contoso-Root-CA", TestContext.Current.CancellationToken);
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso-Issuing-CA", ConfigurationString));

        string found = await _client.GetConfigurationStringAsync("Contoso-Issuing-CA", TestContext.Current.CancellationToken);

        Assert.Equal(ConfigurationString, found);
        Assert.Equal(2, _interop.Enumerations);
    }

    [Fact]
    public async Task A_Certification_Authority_moved_since_the_last_refresh_is_found_at_its_new_address_after_the_next_one()
    {
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso-Issuing-CA", ConfigurationString));
        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);
        _interop.Configurations.Clear();
        _interop.Configurations.Add(new CertificationAuthorityConfiguration(
            "Contoso-Issuing-CA", "ca02.contoso.com\\Contoso Issuing CA"));

        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            "ca02.contoso.com\\Contoso Issuing CA",
            await _client.GetConfigurationStringAsync("Contoso-Issuing-CA", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_Certification_Authority_removed_by_a_refresh_is_named_as_not_enumerated()
    {
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso-Issuing-CA", ConfigurationString));
        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);
        _interop.Configurations.Clear();
        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _client.GetConfigurationStringAsync("Contoso-Issuing-CA", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Every_address_listed_under_a_name_is_found_once_in_the_order_ADCS_listed_them_and_a_submission_takes_the_first()
    {
        // Two spellings of one host are one address; a second host under the same name is kept,
        // for the Issuance Record to choose among (ADR 0022).
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso-Issuing-CA", "ca02.contoso.com\\Contoso Issuing CA"));
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso-Root-CA", "root.contoso.com\\Contoso Root CA"));
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("contoso-issuing-ca", ConfigurationString));
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso-Issuing-CA", "CA02.contoso.com\\Contoso Issuing CA"));
        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);

        IReadOnlyList<string> found = await _client.FindConfigurationStringsAsync("Contoso-Issuing-CA", TestContext.Current.CancellationToken);
        string submittedTo = await _client.GetConfigurationStringAsync("Contoso-Issuing-CA", TestContext.Current.CancellationToken);

        Assert.Equal(["ca02.contoso.com\\Contoso Issuing CA", ConfigurationString], found);
        Assert.Equal("ca02.contoso.com\\Contoso Issuing CA", submittedTo);
    }

    [Fact]
    public async Task Finding_the_addresses_of_a_name_nobody_bears_answers_none_and_costs_no_enumeration()
    {
        // A revocation or a download for a certificate of a Certification Authority that left the
        // directory must not cost a directory round trip each time (ADR 0022).
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso-Issuing-CA", ConfigurationString));

        IReadOnlyList<string> beforeAnyEnumeration = await _client.FindConfigurationStringsAsync(
            "Contoso-Issuing-CA",
            TestContext.Current.CancellationToken);
        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);
        IReadOnlyList<string> unknown = await _client.FindConfigurationStringsAsync("Fabrikam-CA", TestContext.Current.CancellationToken);

        Assert.Empty(beforeAnyEnumeration);
        Assert.Empty(unknown);
        Assert.Equal(1, _interop.Enumerations);
    }

    [Fact]
    public async Task A_Certification_Authority_whose_sanitized_name_is_too_long_for_a_cn_is_found_by_either_form()
    {
        // The cn of the enrollment service object is the sanitized short name or the sanitized
        // name; past 64 characters the two differ, and either finds the Certification Authority.
        _interop.Configurations.Add(new CertificationAuthorityConfiguration(LongSanitizedName, LongConfigurationString)
        {
            SanitizedShortName = LongSanitizedShortName,
        });
        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);

        string byShortName = await _client.GetConfigurationStringAsync(LongSanitizedShortName, TestContext.Current.CancellationToken);
        string byName = await _client.GetConfigurationStringAsync(LongSanitizedName, TestContext.Current.CancellationToken);
        IReadOnlyList<string> found = await _client.FindConfigurationStringsAsync(LongSanitizedShortName, TestContext.Current.CancellationToken);

        Assert.Equal(LongConfigurationString, byShortName);
        Assert.Equal(LongConfigurationString, byName);
        Assert.Equal([LongConfigurationString], found);
        Assert.Equal(1, _interop.Enumerations);
        Assert.Empty(_logger.Entries);
        Assert.Empty(_client.NameCollisions);
    }

    [Fact]
    public async Task A_short_name_with_a_reserved_character_is_one_name_in_both_forms()
    {
        // '&' is sanitized to !0026; the result fits a cn, so the short name is the same name.
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso R!0026D CA", "rd.contoso.com\\Contoso R&D CA")
        {
            SanitizedShortName = "Contoso R!0026D CA",
        });
        _interop.Configurations.Add(new CertificationAuthorityConfiguration("Contoso R!0026D CA", "rd02.contoso.com\\Contoso R&D CA")
        {
            SanitizedShortName = "Contoso R!0026D CA",
        });
        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);

        IReadOnlyList<string> found = await _client.FindConfigurationStringsAsync("contoso r!0026d ca", TestContext.Current.CancellationToken);

        Assert.Equal(["rd.contoso.com\\Contoso R&D CA", "rd02.contoso.com\\Contoso R&D CA"], found);
        Assert.Empty(_logger.Entries);
        Assert.Empty(_client.NameCollisions);
    }

    [Fact]
    public async Task A_name_two_Certification_Authorities_go_by_addresses_neither_and_is_warned_of_once()
    {
        // The long name's short form is another Certification Authority's sanitized name, which
        // ADCS should never produce: neither is addressed by that name, lest one be sent the
        // other's requests, and the long one stays found by its sanitized name.
        _interop.Configurations.Add(new CertificationAuthorityConfiguration(LongSanitizedName, LongConfigurationString)
        {
            SanitizedShortName = LongSanitizedShortName,
        });
        _interop.Configurations.Add(new CertificationAuthorityConfiguration(LongSanitizedShortName, ConfigurationString));
        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);
        await _client.RefreshConfigurationStringsAsync(TestContext.Current.CancellationToken);

        IReadOnlyList<string> found = await _client.FindConfigurationStringsAsync(LongSanitizedShortName, TestContext.Current.CancellationToken);
        InvalidOperationException failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _client.GetConfigurationStringAsync(LongSanitizedShortName, TestContext.Current.CancellationToken));
        string byName = await _client.GetConfigurationStringAsync(LongSanitizedName, TestContext.Current.CancellationToken);

        Assert.Empty(found);
        Assert.Equal(
            $"Certification Authority '{LongSanitizedShortName}' is ambiguous: ADCS enumerates Certification Authorities " +
            $"\"{LongSanitizedName}\", \"{LongSanitizedShortName}\" under that name, so it is not addressed by it, lest one be " +
            "sent another's requests.",
            failure.Message);
        Assert.Equal(LongConfigurationString, byName);
        (LogLevel level, string message) = Assert.Single(_logger.Entries);
        Assert.Equal(LogLevel.Warning, level);
        Assert.Equal(
            $"ADCS enumerates Certification Authorities \"{LongSanitizedName}\", \"{LongSanitizedShortName}\" under the one " +
            $"name \"{LongSanitizedShortName}\", as a sanitized name or a sanitized short name. No configuration string is " +
            "looked up by that name, lest one of them be sent another's requests.",
            message);
        CertificationAuthorityNameCollision collision = Assert.Single(_client.NameCollisions);
        Assert.Equal(LongSanitizedShortName, collision.Name);
        Assert.Equal([LongSanitizedName, LongSanitizedShortName], collision.CertificationAuthorities);
    }

    [Fact]
    public async Task Submits_the_CSR_as_base64_PKCS10_naming_the_Certificate_Template_by_its_cn()
    {
        using TestPki pki = new();
        byte[] csr = pki.SigningRequest();
        ScriptIssued(pki, requestId: 4711);

        await _client.SubmitAsync(
            new CertificateSubmission(ConfigurationString, "AcmeWebServer", csr),
            TestContext.Current.CancellationToken);

        FakeCertificationAuthorityInterop.FakeCertificateRequest request = Assert.Single(_interop.OpenedRequests);
        Assert.Equal(ConfigurationString, request.ConfigurationString);
        Assert.NotNull(request.Submitted);
        // CR_IN_BASE64 | CR_IN_PKCS10: the DER is forwarded byte for byte (ADR 0001), base64 being
        // the lossless encoding the interface takes it in, and the template is named by its cn.
        // With no Request Agent Certificate the CSR goes as the client's own request. The format is
        // a value within CR_IN_FORMATMASK and not a bit: or-ing PKCS#10 together with PKCS#7 would
        // name neither.
        Assert.Equal(0x101, request.Submitted.Value.Flags);
        Assert.Equal(Convert.ToBase64String(csr), request.Submitted.Value.Request);
        Assert.Equal("CertificateTemplate:AcmeWebServer", request.Submitted.Value.Attributes);
        Assert.True(request.Disposed);
    }

    [Fact]
    public async Task An_issued_disposition_carries_the_certificate_and_the_chain_the_CA_built()
    {
        using TestPki pki = new();
        ScriptIssued(pki, requestId: 4711);

        CertificateSubmissionResult result = await _client.SubmitAsync(
            new CertificateSubmission(ConfigurationString, "AcmeWebServer", pki.SigningRequest()),
            TestContext.Current.CancellationToken);

        Assert.Equal(SubmissionDisposition.Issued, result.Disposition);
        Assert.Equal(4711, result.RequestId);
        Assert.Equal(pki.Leaf.RawData, result.Certificate);
        Assert.Equal(
            new[] { pki.Root.RawData, pki.Leaf.RawData, pki.Issuing.RawData }.Select(Convert.ToHexString).Order(),
            result.Chain!.Select(Convert.ToHexString).Order());
    }

    [Fact]
    public async Task A_submission_for_a_template_demanding_a_signature_carries_the_signed_body_instead()
    {
        // CR_IN_BASE64 | CR_IN_PKCS7: the client's request travels inside the signature, and what
        // reaches the Certification Authority is the PKCS#7, signed before the submission (ADR 0042).
        ScriptVerdict(disposition: 2, requestId: 1, lastStatus: 0, "denied", "denied");

        await SubmitAsync([0x30, 0x07, 0x99]);

        Assert.Equal(0x1 | 0x300, _interop.OpenedRequests[0].Submitted!.Value.Flags);
        Assert.Equal(Convert.ToBase64String([0x30, 0x07, 0x99]), _interop.OpenedRequests[0].Submitted!.Value.Request);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_tmcacme_attributes_follow_the_Certificate_Template_on_the_bare_path_and_the_signed_one_alike(bool withSignature)
    {
        ScriptVerdict(disposition: 2, requestId: 1, lastStatus: 0, "denied", "denied");

        await SubmitAsync(
            withSignature ? [0x30, 0x07, 0x99] : null,
            [
                RequestAttributeEntry.Of(RequestAttributeNames.Account, "https://acme.contoso.com/acme/account/a1"),
                RequestAttributeEntry.Of(RequestAttributeNames.ClientUserAgent, "x\nsan:upn=a@b"),
            ]);

        Assert.Equal(
            "CertificateTemplate:AcmeWebServer\nTmcAcmeAccount:https://acme.contoso.com/acme/account/a1\nTmcAcmeClientUserAgent:x san:upn=a@b",
            _interop.OpenedRequests[0].Submitted!.Value.Attributes);
    }

    [Fact]
    public async Task The_Certificate_Template_is_named_in_the_attribute_string_whether_the_submission_is_signed_or_not()
    {
        // The Certification Authority reads the template from the attribute string in either
        // format, so a signed submission names it exactly as a bare one does.
        ScriptVerdict(disposition: 2, requestId: 1, lastStatus: 0, "denied", "denied");

        await SubmitAsync([0x30, 0x07, 0x99]);

        Assert.Equal("CertificateTemplate:AcmeWebServer", _interop.OpenedRequests[0].Submitted!.Value.Attributes);
    }

    [Fact]
    public async Task A_denied_disposition_is_a_denial_carrying_the_CAs_message_and_last_status()
    {
        // ADR 0014: Submit succeeds on a denial; the disposition is the verdict. Both the CA's
        // words and the status behind them go to the client, because a failed Order is its only
        // signal that anything went wrong (ADR 0061).
        ScriptVerdict(
            disposition: 2,
            requestId: 4712,
            lastStatus: unchecked((int)0x80094800),
            "Denied by Policy Module  0x80094800, The request was for a certificate template that is not supported.",
            "The request was for a certificate template that is not supported by the Active Directory Certificate Services policy.");

        CertificateSubmissionResult result = await SubmitAsync();

        Assert.Equal(SubmissionDisposition.Denied, result.Disposition);
        Assert.Equal(4712, result.RequestId);
        Assert.Equal(
            "Denied by Policy Module  0x80094800, The request was for a certificate template that is not supported. " +
            "(last status 0x80094800: The request was for a certificate template that is not supported by the " +
            "Active Directory Certificate Services policy.)",
            result.DispositionMessage);
        Assert.Null(result.Certificate);
    }

    [Fact]
    public async Task A_request_the_CA_held_for_approval_is_a_Pending_Request()
    {
        ScriptVerdict(disposition: 5, requestId: 4713, lastStatus: 0, "Taken Under Submission", "The operation completed successfully.");

        CertificateSubmissionResult result = await SubmitAsync();

        Assert.Equal(SubmissionDisposition.Pending, result.Disposition);
        Assert.Equal(4713, result.RequestId);
        Assert.Equal("Taken Under Submission (last status 0x00000000: The operation completed successfully.)", result.DispositionMessage);
    }

    [Theory]
    [InlineData(1, "Error")]
    [InlineData(4, "IssuedOutOfBand")]
    [InlineData(0, "Incomplete")]
    [InlineData(6, "Revoked")]
    [InlineData(42, "42")]
    public async Task Any_other_disposition_is_a_failure_naming_the_disposition(int code, string name)
    {
        // A certificate issued out of band exists at the CA with nothing to hand over, and a
        // disposition the ACME Server has no use for is not one it can act on: a failure either
        // way, and the name says which so that the operator can look it up.
        ScriptVerdict(disposition: code, requestId: 4714, lastStatus: unchecked((int)0x80004005), "Something went wrong.", "Unspecified error");

        CertificateSubmissionResult result = await SubmitAsync();

        Assert.Equal(SubmissionDisposition.Failed, result.Disposition);
        Assert.Equal(4714, result.RequestId);
        Assert.Equal(
            $"Disposition {name}: Something went wrong. (last status 0x80004005: Unspecified error)",
            result.DispositionMessage);
    }

    [Fact]
    public async Task A_verdict_without_words_from_the_CA_still_carries_the_last_status()
    {
        ScriptVerdict(disposition: 2, requestId: 4715, lastStatus: unchecked((int)0x80070005), "", "Access is denied.");

        CertificateSubmissionResult result = await SubmitAsync();

        Assert.Equal("(last status 0x80070005: Access is denied.)", result.DispositionMessage);
    }

    [Theory]
    [InlineData(null, "Unspecified error", "Disposition Error: (last status 0x80004005: Unspecified error)")]
    [InlineData("Something went wrong.", null, "Disposition Error: Something went wrong. (last status 0x80004005)")]
    [InlineData(null, null, "Disposition Error: (last status 0x80004005)")]
    public async Task A_NULL_BSTR_for_either_text_leaves_the_verdict_without_that_text(
        string? dispositionMessage,
        string? errorMessageText,
        string expected)
    {
        // certcli may return a NULL BSTR, which the runtime marshals as a null string whatever the
        // declaration says. The CA has answered: the result carries its request identifier and
        // disposition, and is not thrown as if the CA had never been reached (ADR 0061).
        ScriptVerdict(disposition: 1, requestId: 4716, lastStatus: unchecked((int)0x80004005), dispositionMessage, errorMessageText);

        CertificateSubmissionResult result = await SubmitAsync();

        Assert.Equal(SubmissionDisposition.Failed, result.Disposition);
        Assert.Equal(4716, result.RequestId);
        Assert.Equal(expected, result.DispositionMessage);
        Assert.Equal(unchecked((int)0x80004005), result.LastStatus);
    }

    [Theory]
    [InlineData("GetDispositionMessage", "Disposition Error: (last status 0x80004005: Unspecified error)")]
    [InlineData("GetErrorMessageText", "Disposition Error: Something went wrong. (last status 0x80004005)")]
    public async Task A_failing_HRESULT_from_either_text_leaves_the_verdict_without_that_text(string getter, string expected)
    {
        ScriptVerdict(disposition: 1, requestId: 4717, lastStatus: unchecked((int)0x80004005), "Something went wrong.", "Unspecified error");
        _interop.Response.AnswerFailures[getter] = ComFailure("Element not found.", unchecked((int)0x80070490));

        CertificateSubmissionResult result = await SubmitAsync();

        Assert.Equal(SubmissionDisposition.Failed, result.Disposition);
        Assert.Equal(4717, result.RequestId);
        Assert.Equal(expected, result.DispositionMessage);
    }

    [Fact]
    public async Task A_denial_without_the_CAs_words_is_still_a_denial()
    {
        ScriptVerdict(disposition: 2, requestId: 4718, lastStatus: unchecked((int)0x80094800), null, "The request was denied.");
        _interop.Response.AnswerFailures["GetDispositionMessage"] = ComFailure("Element not found.", unchecked((int)0x80070490));

        CertificateSubmissionResult result = await SubmitAsync();

        Assert.Equal(SubmissionDisposition.Denied, result.Disposition);
        Assert.Equal(4718, result.RequestId);
        Assert.Equal("(last status 0x80094800: The request was denied.)", result.DispositionMessage);
    }

    [Theory]
    [InlineData("GetLastStatus", 2)]
    [InlineData("GetLastStatus", 5)]
    [InlineData("GetLastStatus", 1)]
    [InlineData("GetDispositionMessage", 2)]
    [InlineData("GetErrorMessageText", 2)]
    public async Task Anything_failing_after_the_CA_answered_is_a_failure_carrying_the_request_identifier_and_the_disposition(
        string getter,
        int disposition)
    {
        // Once Submit has returned, the request row exists at the CA. A failure reading the answer
        // is reported as a failure of this request, never thrown: thrown, it would mark the CA
        // unreachable and send the same request to the next publisher (ADR 0061).
        ScriptVerdict(disposition, requestId: 4719, lastStatus: 0, "Denied by Policy Module", "The operation completed successfully.");
        _interop.Response.AnswerFailures[getter] = new InvalidOperationException("The answer could not be marshalled.");

        CertificateSubmissionResult result = await SubmitAsync();

        Assert.Equal(SubmissionDisposition.Failed, result.Disposition);
        Assert.Equal(4719, result.RequestId);
        Assert.Equal(
            $"Disposition {(RequestDisposition)disposition}, but reading the answer failed: The answer could not be marshalled.",
            result.DispositionMessage);
        Assert.Equal(new InvalidOperationException().HResult, result.LastStatus);
        Assert.True(Assert.Single(_interop.OpenedRequests).Disposed);
    }

    [Fact]
    public async Task An_issued_certificate_that_cannot_be_read_is_a_failure_carrying_the_request_identifier()
    {
        // The CA issued, and the certificate it holds under the request identifier is where an
        // operator finds it; the response this object cached could not be read.
        _interop.Response.Disposition = 3;
        _interop.Response.RequestId = 4720;

        CertificateSubmissionResult result = await SubmitAsync();

        Assert.Equal(SubmissionDisposition.Failed, result.Disposition);
        Assert.Equal(4720, result.RequestId);
        Assert.StartsWith("Disposition Issued, but reading the answer failed: ", result.DispositionMessage, StringComparison.Ordinal);
        Assert.Null(result.Certificate);
    }

    [Fact]
    public async Task A_request_identifier_that_cannot_be_read_still_makes_an_answer_and_not_an_unreachable_CA()
    {
        ScriptVerdict(disposition: 2, requestId: 4721, lastStatus: 0, "Denied by Policy Module", "The operation completed successfully.");
        _interop.Response.AnswerFailures["GetRequestId"] = ComFailure("The remote procedure call failed.", unchecked((int)0x800706BE));

        CertificateSubmissionResult result = await SubmitAsync();

        Assert.Equal(SubmissionDisposition.Failed, result.Disposition);
        Assert.Equal(0, result.RequestId);
        Assert.Equal("Disposition Denied, but reading the answer failed: The remote procedure call failed.", result.DispositionMessage);
        Assert.Equal(unchecked((int)0x800706BE), result.LastStatus);
    }

    [Fact]
    public async Task A_submission_reads_the_CAs_name_over_the_same_object_before_it_sends_anything()
    {
        await SubmitAsync();

        FakeCertificationAuthorityInterop.FakeCertificateRequest request = Assert.Single(_interop.OpenedRequests);
        Assert.Equal((6, 0, 4), Assert.Single(request.PropertiesRead));
        Assert.NotNull(request.Submitted);
    }

    [Theory]
    [InlineData(unchecked((int)0x800706BA))]
    [InlineData(unchecked((int)0x800706BB))]
    [InlineData(unchecked((int)0x8007274D))]
    [InlineData(unchecked((int)0x80072751))]
    public async Task A_CA_that_does_not_answer_its_name_was_sent_nothing_and_fails_the_submission_as_unreachable(int hresult)
    {
        // Nothing has been sent when the name is read, so any transport failure there proves the
        // request never arrived: the caller may go on to another publisher (ADR 0061).
        _interop.Response.PropertyFailure = ComFailure("The RPC server is unavailable.", hresult);

        CertificationAuthorityUnreachableException failure =
            await Assert.ThrowsAsync<CertificationAuthorityUnreachableException>(() => SubmitAsync());

        Assert.Equal(hresult, failure.HResult);
        FakeCertificationAuthorityInterop.FakeCertificateRequest request = Assert.Single(_interop.OpenedRequests);
        Assert.Null(request.Submitted);
        Assert.True(request.Disposed);
    }

    [Fact]
    public async Task A_CA_that_refuses_its_name_to_the_Enrollment_Identity_is_sent_nothing_and_refuses_the_submission()
    {
        _interop.Response.PropertyFailure = ComFailure("Denied by Policy Module", unchecked((int)0x80094011));

        await Assert.ThrowsAsync<EnrollmentRefusedException>(() => SubmitAsync());

        Assert.Null(Assert.Single(_interop.OpenedRequests).Submitted);
    }

    [Fact]
    public async Task A_CA_whose_name_read_fails_any_other_way_is_sent_nothing_and_keeps_its_own_error()
    {
        _interop.Response.PropertyFailure = ComFailure("The remote procedure call failed.", unchecked((int)0x800706BE));

        System.Runtime.InteropServices.COMException failure =
            await Assert.ThrowsAsync<System.Runtime.InteropServices.COMException>(() => SubmitAsync());

        Assert.Equal(unchecked((int)0x800706BE), failure.HResult);
        Assert.Null(Assert.Single(_interop.OpenedRequests).Submitted);
    }

    [Fact]
    public async Task A_name_read_failing_with_a_transport_code_outside_COM_is_not_a_transport_failure()
    {
        _interop.Response.PropertyFailure = new InvalidOperationException("Not the CA.") { HResult = unchecked((int)0x800706BA) };

        await Assert.ThrowsAsync<InvalidOperationException>(() => SubmitAsync());
    }

    [Fact]
    public async Task A_CA_that_answered_its_name_and_then_is_unavailable_to_the_submission_may_have_the_request()
    {
        // What the lab saw when the Certification Authority died with the call inside it (#1907):
        // RPC_S_SERVER_UNAVAILABLE from Submit, after it had answered. It is left as it came, so
        // the caller records an outcome nobody knows and sends the request nowhere else (ADR 0128).
        _interop.Response.SubmitFailure = ComFailure("The RPC server is unavailable.", unchecked((int)0x800706BA));

        System.Runtime.InteropServices.COMException failure =
            await Assert.ThrowsAsync<System.Runtime.InteropServices.COMException>(() => SubmitAsync());

        Assert.Equal(unchecked((int)0x800706BA), failure.HResult);
        Assert.True(Assert.Single(_interop.OpenedRequests).Disposed);
    }

    [Theory]
    [InlineData(unchecked((int)0x800706BB))]
    [InlineData(unchecked((int)0x8007274D))]
    [InlineData(unchecked((int)0x80072751))]
    public async Task A_submission_refused_before_the_call_was_taken_fails_as_unreachable(int hresult)
    {
        // The call itself failing in the transport is not a disposition, and nothing was delivered:
        // the caller may go on to another publisher or leave the Order ready (ADR 0061).
        _interop.Response.SubmitFailure = ComFailure("The RPC server is unavailable.", hresult);

        CertificationAuthorityUnreachableException failure =
            await Assert.ThrowsAsync<CertificationAuthorityUnreachableException>(() => SubmitAsync());

        Assert.Equal("The RPC server is unavailable.", failure.Message);
        Assert.Equal(hresult, failure.HResult);
        Assert.IsType<System.Runtime.InteropServices.COMException>(failure.InnerException);
        Assert.True(Assert.Single(_interop.OpenedRequests).Disposed);
    }

    [Fact]
    public async Task A_submission_failing_any_other_way_keeps_its_own_error()
    {
        // A failure that might have been the CA's own, such as a call that broke midway, is not
        // known to have been undelivered, so it is left as it came (ADR 0061).
        _interop.Response.SubmitFailure = ComFailure("The remote procedure call failed.", unchecked((int)0x800706BE));

        System.Runtime.InteropServices.COMException failure =
            await Assert.ThrowsAsync<System.Runtime.InteropServices.COMException>(() => SubmitAsync());

        Assert.Equal("The remote procedure call failed.", failure.Message);
    }

    [Fact]
    public async Task A_failure_that_is_not_a_COM_error_is_not_a_transport_failure_whatever_code_it_carries()
    {
        _interop.Response.SubmitFailure = new InvalidOperationException("Not the CA.") { HResult = unchecked((int)0x800706BA) };

        await Assert.ThrowsAsync<InvalidOperationException>(() => SubmitAsync());
    }

    [Fact]
    public async Task The_probe_reads_the_name_and_then_the_loaded_templates_over_one_fresh_connection_and_submits_nothing()
    {
        // CR_PROP_CANAME as a string opens the connection the way a submission would (ADR 0019);
        // CR_PROP_TEMPLATES follows over the same one (ADR 0061).
        _interop.Response.Properties[0x1D] = "AcmeWebServer\n1.3.6.1.4.1.311.21.8.1\nUser\n\nAcmeClient\n1.3.6.1.4.1.311.21.8.2\n\0";

        CertificationAuthorityProbe probe = await _client.ProbeAsync(ConfigurationString, TestContext.Current.CancellationToken);

        FakeCertificationAuthorityInterop.FakeCertificateRequest request = Assert.Single(_interop.OpenedRequests);
        Assert.Equal(ConfigurationString, request.ConfigurationString);
        Assert.Equal([(6, 0, 4), (0x1D, 0, 4)], request.PropertiesRead);
        Assert.Null(request.Submitted);
        Assert.True(request.Disposed);
        Assert.Null(probe.TemplatesUnreadable);
        // Each template by its OID (ADR 0063); one the CA names without an OID is not among them.
        Assert.Equal(["1.3.6.1.4.1.311.21.8.1", "1.3.6.1.4.1.311.21.8.2"], probe.LoadedTemplates!.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task A_CA_that_answers_its_name_and_not_its_templates_was_reached_and_says_why_the_list_is_missing()
    {
        _interop.Response.PropertyFailures[0x1D] = ComFailure("The parameter is incorrect.", unchecked((int)0x80070057));

        CertificationAuthorityProbe probe = await _client.ProbeAsync(ConfigurationString, TestContext.Current.CancellationToken);

        Assert.Null(probe.LoadedTemplates);
        Assert.Equal("The parameter is incorrect.", probe.TemplatesUnreadable);
        Assert.True(Assert.Single(_interop.OpenedRequests).Disposed);
    }

    [Theory]
    [InlineData(unchecked((int)0x80094011))]
    [InlineData(unchecked((int)0x80070005))]
    public async Task A_CA_that_refuses_the_Enrollment_Identity_the_name_refuses_the_probe(int hresult)
    {
        // The read of the name is subject to Enroll on the CA as a submission is (MS-CSRA), so the
        // probe classifies the refusal exactly as a submission does (ADR 0061).
        _interop.Response.PropertyFailure = ComFailure("Denied by Policy Module", hresult);

        EnrollmentRefusedException refused = await Assert.ThrowsAsync<EnrollmentRefusedException>(() =>
            _client.ProbeAsync(ConfigurationString, TestContext.Current.CancellationToken));

        Assert.Equal(hresult, refused.HResult);
        Assert.Equal(
            $"Certification Authority '{ConfigurationString}' refused to let the Enrollment Identity request certificates: " +
            "it does not grant the Enroll permission (Request Certificates) on itself to the identity this ACME Server " +
            "runs as, or has had it removed for maintenance. The Certification Authority said: Denied by Policy Module",
            refused.Message);
        Assert.Equal((6, 0, 4), Assert.Single(Assert.Single(_interop.OpenedRequests).PropertiesRead));
        Assert.True(Assert.Single(_interop.OpenedRequests).Disposed);
    }

    [Fact]
    public async Task Access_denied_raised_by_the_runtime_as_unauthorized_access_is_a_refusal_for_the_probe_and_a_submission_alike()
    {
        // The runtime maps E_ACCESSDENIED to UnauthorizedAccessException, not to a COMException,
        // so a refusal answered at the DCOM layer arrives as that type.
        _interop.Response.PropertyFailure = new UnauthorizedAccessException("Access is denied.");
        _interop.Response.SubmitFailure = new UnauthorizedAccessException("Access is denied.");

        await Assert.ThrowsAsync<EnrollmentRefusedException>(() =>
            _client.ProbeAsync(ConfigurationString, TestContext.Current.CancellationToken));
        EnrollmentRefusedException refused = await Assert.ThrowsAsync<EnrollmentRefusedException>(() => SubmitAsync());

        Assert.Equal(unchecked((int)0x80070005), refused.HResult);
    }

    [Fact]
    public async Task A_submission_the_CA_refuses_for_its_own_Enroll_permission_is_a_refusal_naming_the_permission()
    {
        _interop.Response.SubmitFailure = ComFailure("The permissions on this CA do not allow the current user to enroll.", unchecked((int)0x80094011));

        EnrollmentRefusedException refused = await Assert.ThrowsAsync<EnrollmentRefusedException>(() => SubmitAsync());

        Assert.Equal(unchecked((int)0x80094011), refused.HResult);
        Assert.Contains("Request Certificates", refused.Message);
    }

    [Fact]
    public async Task An_unauthorized_access_that_is_not_access_denied_is_not_a_refusal()
    {
        // Only the two answers that mean "this identity may not ask" are refusals; anything else
        // a probe hits is left to the caller, which reports the CA unreachable.
        _interop.Response.PropertyFailure = new UnauthorizedAccessException("Something else.") { HResult = unchecked((int)0x80004005) };

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            _client.ProbeAsync(ConfigurationString, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_failure_that_is_not_the_CA_answering_is_not_a_refusal_whatever_its_HRESULT()
    {
        // Only what the COM call itself raised is the CA's answer; an exception of another kind
        // that happens to carry the same code is not.
        _interop.Response.PropertyFailure = new InvalidOperationException("Not the CA.") { HResult = unchecked((int)0x80094011) };

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _client.ProbeAsync(ConfigurationString, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task An_unreachable_CA_fails_the_probe_with_its_own_error()
    {
        _interop.Response.PropertyFailure = ComFailure("The RPC server is unavailable.", unchecked((int)0x800706BA));

        System.Runtime.InteropServices.COMException failure = await Assert.ThrowsAsync<System.Runtime.InteropServices.COMException>(() =>
            _client.ProbeAsync(ConfigurationString, TestContext.Current.CancellationToken));

        Assert.Equal("The RPC server is unavailable.", failure.Message);
        Assert.True(Assert.Single(_interop.OpenedRequests).Disposed);
    }

    [Fact]
    public async Task Retrieves_a_certificate_by_request_identifier_over_a_fresh_object_bound_to_that_CA_and_submits_nothing()
    {
        // ADR 0022: the CA is the authoritative store, and ADR 0019: fetching one row by the key
        // we recorded is permitted, an enumeration never. GetIssuedCertificate takes either a
        // request identifier or a serial number; the request identifier is the CA's own primary
        // key, so it is what is asked with, and the serial slot stays empty.
        using TestPki pki = new();
        ScriptRetrieval(pki, disposition: 3);

        RetrievedCertificate? retrieved = await _client.RetrieveCertificateAsync(
            ConfigurationString,
            4711,
            TestContext.Current.CancellationToken);

        FakeCertificationAuthorityInterop.FakeCertificateRequest request = Assert.Single(_interop.OpenedRequests);
        Assert.Equal(ConfigurationString, request.ConfigurationString);
        Assert.Equal((4711, ""), request.Retrieved);
        Assert.Null(request.Submitted);
        Assert.Empty(request.PropertiesRead);
        Assert.True(request.Disposed);
        Assert.NotNull(retrieved);
        Assert.Equal(pki.Leaf.RawData, retrieved.Certificate);
        Assert.Equal(
            new[] { pki.Root.RawData, pki.Leaf.RawData, pki.Issuing.RawData }.Select(Convert.ToHexString).Order(),
            retrieved.Chain.Select(Convert.ToHexString).Order());
    }

    [Fact]
    public async Task A_revoked_certificate_is_still_retrieved_since_the_CA_still_holds_it()
    {
        // The cached path serves a revoked certificate as it did before revocation; the CA path
        // does the same, so that a client sees one behaviour whichever path answers it.
        using TestPki pki = new();
        ScriptRetrieval(pki, disposition: 6);

        RetrievedCertificate? retrieved = await _client.RetrieveCertificateAsync(
            ConfigurationString,
            4711,
            TestContext.Current.CancellationToken);

        Assert.NotNull(retrieved);
        Assert.Equal(pki.Leaf.RawData, retrieved.Certificate);
    }

    [Fact]
    public async Task A_request_row_the_CA_no_longer_holds_is_reported_as_not_held()
    {
        // ERROR_FILE_NOT_FOUND is what the CA database answers for a row that is not there —
        // the same code a revocation by a misspelt serial number gets — which is what
        // 'certutil -deleterow' leaves behind. Permanent, so null rather than a failure.
        _interop.Response.RetrievalFailure =
            ComFailure("The system cannot find the file specified.", unchecked((int)0x80070002));

        RetrievedCertificate? retrieved = await _client.RetrieveCertificateAsync(
            ConfigurationString,
            4711,
            TestContext.Current.CancellationToken);

        Assert.Null(retrieved);
        Assert.True(Assert.Single(_interop.OpenedRequests).Disposed);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(5)]
    public async Task A_request_the_CA_holds_but_never_issued_a_certificate_for_is_reported_as_not_held(int disposition)
    {
        // Nothing to hand over: the row exists, but no certificate does. The Issuance Record said
        // one was issued under this identifier, so this cannot happen to a CA database left
        // alone; whatever was done to it, there is nothing the ACME Server can retrieve.
        _interop.Response.RetrievalDisposition = disposition;

        RetrievedCertificate? retrieved = await _client.RetrieveCertificateAsync(
            ConfigurationString,
            4711,
            TestContext.Current.CancellationToken);

        Assert.Null(retrieved);
        Assert.True(Assert.Single(_interop.OpenedRequests).Disposed);
    }

    [Fact]
    public async Task A_retrieval_that_never_reached_the_CA_fails_as_unreachable()
    {
        _interop.Response.RetrievalFailure =
            ComFailure("The RPC server is unavailable.", unchecked((int)0x800706BA));

        CertificationAuthorityUnreachableException failure = await Assert.ThrowsAsync<CertificationAuthorityUnreachableException>(() =>
            _client.RetrieveCertificateAsync(ConfigurationString, 4711, TestContext.Current.CancellationToken));

        Assert.Equal("The RPC server is unavailable.", failure.Message);
        Assert.Equal(unchecked((int)0x800706BA), failure.HResult);
        Assert.True(Assert.Single(_interop.OpenedRequests).Disposed);
    }

    [Fact]
    public async Task A_retrieval_failing_any_other_way_keeps_its_own_error()
    {
        // Not a wait: it reaches the global handler as it is (ADR 0061).
        _interop.Response.RetrievalFailure =
            ComFailure("Access is denied.", unchecked((int)0x80070005));

        System.Runtime.InteropServices.COMException failure = await Assert.ThrowsAsync<System.Runtime.InteropServices.COMException>(() =>
            _client.RetrieveCertificateAsync(ConfigurationString, 4711, TestContext.Current.CancellationToken));

        Assert.Equal("Access is denied.", failure.Message);
        Assert.True(Assert.Single(_interop.OpenedRequests).Disposed);
    }

    [Fact]
    public async Task Revokes_by_serial_number_in_lowercase_hex_with_the_reason_code_as_it_is_and_effective_now()
    {
        // RFC 5280 reason numbers are what ADCS takes; a zero date tells the CA to use its own
        // clock, which is the only clock a revocation date should come from. The serial number is
        // matched against the CA database, which holds it in lowercase hex, case-sensitively:
        // the uppercase form the platform prints is "not found" there.
        await _client.RevokeCertificateAsync(
            ConfigurationString,
            "1A2B3C",
            RevocationReason.KeyCompromise,
            TestContext.Current.CancellationToken);

        FakeCertificationAuthorityInterop.FakeCertificateAdministration administration = Assert.Single(_interop.OpenedAdministrations);
        Assert.Equal(ConfigurationString, administration.ConfigurationString);
        Assert.Equal(("1a2b3c", 1, DateTime.FromOADate(0)), Assert.Single(administration.Revoked));
        Assert.True(administration.Disposed);
    }

    [Fact]
    public async Task Names_the_missing_officer_right_when_the_CA_refuses_an_administration_call()
    {
        // E_ACCESSDENIED from the administration interface means the Enrollment Identity holds
        // no Certificate Manager (officer) right on that CA (ADR 0004). The message says which
        // right to grant, and that CA Administrator is not it (ADR 0015).
        _interop.AdministrationFailure =
            ComFailure("Access is denied.", unchecked((int)0x80070005));

        InvalidOperationException failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _client.RevokeCertificateAsync(ConfigurationString, "1a2b3c", RevocationReason.Unspecified, TestContext.Current.CancellationToken));

        Assert.Equal(
            $"Certification Authority '{ConfigurationString}' refused the Enrollment Identity access: it does not hold " +
            "the 'Issue and Manage Certificates' (Certificate Manager, officer) right there. Grant that right on the " +
            "Certification Authority's Security tab to the identity this ACME Server runs as, and not 'Manage CA', " +
            "which is neither needed nor wanted.",
            failure.Message);
        Assert.Equal(unchecked((int)0x80070005), failure.HResult);
        Assert.True(Assert.Single(_interop.OpenedAdministrations).Disposed);
    }

    [Fact]
    public async Task Names_the_missing_officer_right_when_the_refusal_arrives_as_unauthorized_access()
    {
        // The runtime raises E_ACCESSDENIED from a COM call as UnauthorizedAccessException, not
        // as a COMException, so that is the shape a real refusal most likely takes.
        _interop.AdministrationFailure = new UnauthorizedAccessException("Access is denied.");

        InvalidOperationException failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _client.RevokeCertificateAsync(ConfigurationString, "1a2b3c", RevocationReason.Unspecified, TestContext.Current.CancellationToken));

        Assert.Contains("Issue and Manage Certificates", failure.Message);
        Assert.IsType<UnauthorizedAccessException>(failure.InnerException);
        Assert.Equal(unchecked((int)0x80070005), failure.HResult);
        Assert.True(Assert.Single(_interop.OpenedAdministrations).Disposed);
    }

    [Fact]
    public async Task An_unauthorized_access_that_is_not_access_denied_is_reported_as_it_is()
    {
        _interop.AdministrationFailure = new UnauthorizedAccessException("Something else.") { HResult = unchecked((int)0x80004005) };

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            _client.RevokeCertificateAsync(ConfigurationString, "1a2b3c", RevocationReason.Unspecified, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_failure_that_is_not_the_CA_answering_is_reported_as_it_is_whatever_its_HRESULT()
    {
        _interop.AdministrationFailure = new InvalidOperationException("Not the CA.") { HResult = unchecked((int)0x80070005) };

        InvalidOperationException failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _client.RevokeCertificateAsync(ConfigurationString, "1a2b3c", RevocationReason.Unspecified, TestContext.Current.CancellationToken));

        Assert.Equal("Not the CA.", failure.Message);
    }

    [Fact]
    public async Task Any_other_failure_of_an_administration_call_is_reported_as_it_is()
    {
        _interop.AdministrationFailure =
            ComFailure("The RPC server is unavailable.", unchecked((int)0x800706BA));

        System.Runtime.InteropServices.COMException failure = await Assert.ThrowsAsync<System.Runtime.InteropServices.COMException>(() =>
            _client.RevokeCertificateAsync(ConfigurationString, "1a2b3c", RevocationReason.Unspecified, TestContext.Current.CancellationToken));

        Assert.Equal("The RPC server is unavailable.", failure.Message);
        Assert.True(Assert.Single(_interop.OpenedAdministrations).Disposed);
    }

    [Fact]
    public async Task The_administration_probe_reads_the_CA_name_over_the_administration_interface_and_releases_it()
    {
        // A property read changes nothing at the CA (ADR 0004); CR_PROP_CANAME is the lightest one.
        await _client.ProbeAdministrationAsync(ConfigurationString, TestContext.Current.CancellationToken);

        FakeCertificationAuthorityInterop.FakeCertificateAdministration administration = Assert.Single(_interop.OpenedAdministrations);
        Assert.Equal(ConfigurationString, administration.ConfigurationString);
        Assert.Equal((6, 0, 4), Assert.Single(administration.PropertiesRead));
        Assert.Empty(administration.Revoked);
        Assert.True(administration.Disposed);
    }

    [Fact]
    public async Task The_administration_probe_reports_a_blocked_interface_as_the_transport_said_it()
    {
        _interop.AdministrationFailure = ComFailure("The RPC server is unavailable.", unchecked((int)0x800706BA));

        System.Runtime.InteropServices.COMException failure = await Assert.ThrowsAsync<System.Runtime.InteropServices.COMException>(() =>
            _client.ProbeAdministrationAsync(ConfigurationString, TestContext.Current.CancellationToken));

        Assert.Equal("The RPC server is unavailable.", failure.Message);
        Assert.True(Assert.Single(_interop.OpenedAdministrations).Disposed);
    }

    [Fact]
    public async Task The_administration_probe_names_the_officer_right_never_Read_nor_a_port_when_access_is_denied()
    {
        // The CA answered and refused: the identity lacks the officer right revocation needs.
        _interop.AdministrationFailure = new UnauthorizedAccessException("Access is denied.");

        AdministrationDeniedException failure = await Assert.ThrowsAsync<AdministrationDeniedException>(() =>
            _client.ProbeAdministrationAsync(ConfigurationString, TestContext.Current.CancellationToken));

        Assert.Equal(
            $"Certification Authority '{ConfigurationString}' answered and refused this ACME Server's identity its " +
            "administration interface: the identity lacks 'Issue and Manage Certificates' there, so revocation will " +
            "fail. Grant that right on the Certification Authority's Security tab (not 'Manage CA').",
            failure.Message);
        Assert.DoesNotContain("Read ", failure.Message);
        Assert.DoesNotContain("445", failure.Message);
        Assert.IsType<UnauthorizedAccessException>(failure.InnerException);
        Assert.True(Assert.Single(_interop.OpenedAdministrations).Disposed);
    }

    [Fact]
    public async Task The_administration_library_is_verified_by_loading_it()
    {
        await _client.VerifyAdministrationAvailableAsync(TestContext.Current.CancellationToken);

        Assert.Equal(1, _interop.AdministrationLibraryLoads);
    }

    [Fact]
    public async Task Names_the_library_and_the_HRESULT_when_the_administration_class_is_not_registered()
    {
        // REGDB_E_CLASSNOTREG: certadm.dll is not on the machine, which is what a Windows client looks
        // like from here. Without it nothing can be revoked (ADR 0014), so the message names the
        // library and the HRESULT.
        _interop.AdministrationLibraryFailure =
            ComFailure("Class not registered", unchecked((int)0x80040154));

        InvalidOperationException failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _client.VerifyAdministrationAvailableAsync(TestContext.Current.CancellationToken));

        Assert.Equal(
            "The AD CS administration library (certadm.dll, part of Windows Server) could not be loaded on this host " +
            "(HRESULT 0x80040154), so no certificate could be revoked. Revocation needs it; run the ACME Server on " +
            "Windows Server, or set Acme:Revocation:Enabled to false.",
            failure.Message);
        Assert.DoesNotContain("RSAT", failure.Message);
        Assert.DoesNotContain("management tools", failure.Message);
    }

    [Fact]
    public async Task Any_other_failure_to_load_the_administration_library_is_reported_as_it_is()
    {
        _interop.AdministrationLibraryFailure =
            ComFailure("Access is denied.", unchecked((int)0x80070005));

        System.Runtime.InteropServices.COMException failure = await Assert.ThrowsAsync<System.Runtime.InteropServices.COMException>(() =>
            _client.VerifyAdministrationAvailableAsync(TestContext.Current.CancellationToken));

        Assert.Equal("Access is denied.", failure.Message);
    }

    private Task<CertificateSubmissionResult> SubmitAsync(byte[]? requestAgentSignedRequest = null, IReadOnlyList<RequestAttributeEntry>? attributes = null) =>
        _client.SubmitAsync(
            new CertificateSubmission(
                ConfigurationString,
                "AcmeWebServer",
                [0x30, 0x00],
                requestAgentSignedRequest,
                attributes),
            TestContext.Current.CancellationToken);

    /// <summary>A failed COM call, as the runtime surfaces it: the message and the HRESULT.</summary>
    [SuppressMessage(
        "Usage",
        "CA2201:Do not raise reserved exception types",
        Justification = "The COM seam fails with COMException, which CertificationAuthorityClient catches and reads " +
            "the HRESULT of; the fake has to raise exactly that type for the translation to be under test.")]
    private static System.Runtime.InteropServices.COMException ComFailure(string message, int errorCode) =>
        new(message, errorCode);

    private void ScriptVerdict(int disposition, int requestId, int lastStatus, string? dispositionMessage, string? errorMessageText)
    {
        _interop.Response.Disposition = disposition;
        _interop.Response.RequestId = requestId;
        _interop.Response.LastStatus = lastStatus;
        _interop.Response.DispositionMessage = dispositionMessage;
        _interop.Response.ErrorMessageText = errorMessageText;
    }

    private void ScriptIssued(TestPki pki, int requestId)
    {
        _interop.Response.Disposition = 3;
        _interop.Response.RequestId = requestId;
        ScriptCertificate(pki);
    }

    private void ScriptRetrieval(TestPki pki, int disposition)
    {
        _interop.Response.RetrievalDisposition = disposition;
        ScriptCertificate(pki);
    }

    private void ScriptCertificate(TestPki pki)
    {
        // ADCS wraps base64 at 64 columns with CRLF; the ACME Server has to take it as it comes.
        _interop.Response.Certificates[0x1] = Convert.ToBase64String(pki.Leaf.RawData, Base64FormattingOptions.InsertLineBreaks) + "\r\n";
        _interop.Response.Certificates[0x101] = Convert.ToBase64String(pki.Pkcs7Chain(), Base64FormattingOptions.InsertLineBreaks) + "\r\n";
    }

    [Theory]
    [InlineData("AcmeWebServer\r\n1.3.6.1.4.1.311.21.8.1\r\nAcmeClient\r\n1.3.6.1.4.1.311.21.8.2\r\n")]
    [InlineData("AcmeWebServer\r\n1.3.6.1.4.1.311.21.8.1\r\nAcmeClient\r\n1.3.6.1.4.1.311.21.8.2\r\nTruncated")]
    [InlineData("AcmeWebServer\n 1.3.6.1.4.1.311.21.8.1 \nAcmeClient\n1.3.6.1.4.1.311.21.8.2\0\0")]
    public async Task The_loaded_templates_are_read_whatever_line_ends_padding_or_unpaired_last_name_the_CA_writes(string templates)
    {
        // An OID compared with a carriage return or a NUL still on it would match no template in
        // the directory, and every one would read as not loaded at the CA (ADR 0061, ADR 0063).
        _interop.Response.Properties[0x1D] = templates;

        CertificationAuthorityProbe probe = await _client.ProbeAsync(ConfigurationString, TestContext.Current.CancellationToken);

        Assert.Null(probe.TemplatesUnreadable);
        Assert.Equal(["1.3.6.1.4.1.311.21.8.1", "1.3.6.1.4.1.311.21.8.2"], probe.LoadedTemplates!.Order(StringComparer.Ordinal));
    }
}
