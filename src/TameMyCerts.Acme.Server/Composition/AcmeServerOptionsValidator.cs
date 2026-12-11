using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>
/// Refuses at startup a configuration the ACME Server cannot serve from, so that a deployment fails
/// where an administrator is watching rather than at the first client request.
/// </summary>
public sealed class AcmeServerOptionsValidator : IValidateOptions<AcmeServerOptions>
{
    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, AcmeServerOptions options)
    {
        List<string> failures = [];

        if (string.IsNullOrWhiteSpace(options.BaseUrl))
        {
            failures.Add(
                $"{AcmeServerOptions.SectionName}:{nameof(AcmeServerOptions.BaseUrl)} is required. " +
                "Set it to the canonical absolute URL clients reach this ACME Server on, for " +
                "example 'https://acme.contoso.com/'.");
        }
        else if (!Uri.TryCreate(options.BaseUrl, UriKind.Absolute, out Uri? baseUrl)
                 || baseUrl.Scheme != Uri.UriSchemeHttps)
        {
            // RFC 8555 section 6.1: use of HTTPS is REQUIRED. The ACME Server refuses every request
            // that did not arrive over TLS, so a base URL naming http could only hand clients
            // addresses that are refused (ADR 0075).
            failures.Add(
                $"{AcmeServerOptions.SectionName}:{nameof(AcmeServerOptions.BaseUrl)} " +
                $"('{options.BaseUrl}') is not an absolute https URL. ACME is served over HTTPS only.");
        }

        if (string.IsNullOrWhiteSpace(options.ConnectionString))
        {
            failures.Add(
                $"{AcmeServerOptions.SectionName}:{nameof(AcmeServerOptions.ConnectionString)} is required.");
        }
        else if (SqlServerConnectionString.Refusal(options.ConnectionString) is { } refusal)
        {
            failures.Add($"{AcmeServerOptions.SectionName}:{nameof(AcmeServerOptions.ConnectionString)}: {refusal}");
        }

        // Empty is the default and means no Terms of Service. Only http and https are accepted:
        // every target client shows or fetches the URL for a human, and a data: or file: URL is
        // nothing a client's user can follow.
        if (IsUnusableLink(options.TermsOfServiceUrl))
        {
            failures.Add(
                $"{AcmeServerOptions.SectionName}:{nameof(AcmeServerOptions.TermsOfServiceUrl)} " +
                $"('{options.TermsOfServiceUrl}') is not an absolute http or https URL. Leave it empty " +
                "to offer no Terms of Service.");
        }

        // The privacy policy URL is shown on the landing page to a person, so it is held to the
        // same rule as the Terms of Service URL.
        if (IsUnusableLink(options.PrivacyPolicyUrl))
        {
            failures.Add(
                $"{AcmeServerOptions.SectionName}:{nameof(AcmeServerOptions.PrivacyPolicyUrl)} " +
                $"('{options.PrivacyPolicyUrl}') is not an absolute http or https URL. Leave it empty " +
                "to link no privacy policy.");
        }

        return failures.Count is 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>Whether a configured link is set and is not an absolute http or https URL. Empty means none.</summary>
    private static bool IsUnusableLink(string url) =>
        !string.IsNullOrWhiteSpace(url)
        && (!Uri.TryCreate(url, UriKind.Absolute, out Uri? parsed)
            || (parsed.Scheme != Uri.UriSchemeHttps && parsed.Scheme != Uri.UriSchemeHttp));
}
