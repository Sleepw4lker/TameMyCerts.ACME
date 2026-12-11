using TameMyCerts.Acme.Domain.Configuration;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>Configuration the ACME Server cannot run without.</summary>
public sealed class AcmeServerOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = DeploymentSettings.Section;

    /// <summary>
    /// The canonical absolute base URL clients reach this ACME Server on, for example
    /// <c>https://acme.contoso.com/</c>.
    /// </summary>
    /// <remarks>
    /// Required rather than derived from the request, because absolute URLs are handed to clients
    /// and stored. No forwarding header decides a URL: <c>X-Forwarded-Host</c> and <c>Forwarded</c>
    /// are never read, and a Trusted Proxy (<see cref="TrustedProxyOptions"/>) is believed only about
    /// the client's address.
    /// </remarks>
    public string BaseUrl { get; set; } = string.Empty;

    /// <summary>The connection string for the ACME Server's database.</summary>
    public string ConnectionString { get; set; } = string.Empty;

    /// <summary>
    /// The URL of the deployment's Terms of Service, or empty when it has none. Set, it is the
    /// directory's <c>termsOfService</c>, and an Account is only created for a client that agrees
    /// (RFC 8555 §7.3). The document is hosted elsewhere; the ACME Server only names it.
    /// </summary>
    /// <remarks>
    /// Read once at startup like <see cref="BaseUrl"/>: a URL that cannot be handed to a client is
    /// refused where an administrator is watching, and a reload cannot do that (issue #85).
    /// </remarks>
    public string TermsOfServiceUrl { get; set; } = string.Empty;

    /// <summary>
    /// The URL of the operator's privacy policy, or empty when there is none to link. Set, the
    /// landing page's Data protection section links it. The ACME Server names no controller; the
    /// operator's policy does. The document is hosted elsewhere.
    /// </summary>
    /// <remarks>Read once at startup and validated like <see cref="TermsOfServiceUrl"/>.</remarks>
    public string PrivacyPolicyUrl { get; set; } = string.Empty;
}
