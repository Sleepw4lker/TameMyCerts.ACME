using TameMyCerts.Acme.Domain.Configuration;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>
/// The Trusted Proxies: the reverse proxies whose <c>X-Forwarded-For</c> the ACME Server believes.
/// </summary>
/// <remarks>
/// <para>
/// Bound from the <c>Acme</c> section itself, beside <see cref="AcmeServerOptions"/>, but read live
/// through the reload gate (ADR 0059): an edit takes effect on the next request, and an edit that
/// fails validation is rejected and leaves the previous list in force. The rest of the section is
/// read once at startup and is not touched by this.
/// </para>
/// <para>
/// A request whose connection comes from a Trusted Proxy is attributed to the last hop of its
/// <c>X-Forwarded-For</c>, its Client Address; every other request to its connection's own
/// address, whatever headers it carries. Nothing else a proxy could send is read: not
/// <c>Forwarded</c>, not <c>X-Forwarded-Proto</c>, not <c>X-Forwarded-Host</c>. URLs come from
/// <c>Acme:BaseUrl</c>, and the scheme and TLS version that count are the connection's own, so the
/// proxy re-encrypts to the HTTPS binding (ADR 0070, ADR 0075).
/// </para>
/// </remarks>
public sealed class TrustedProxyOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = DeploymentSettings.Section;

    /// <summary>The setting's full name, as messages and documentation write it.</summary>
    public const string Setting = SectionName + ":" + nameof(TrustedProxies);

    /// <summary>
    /// The addresses and CIDR ranges of the reverse proxies, a list (ADR 0118). Missing or empty,
    /// the default, no proxy is trusted and no forwarding header is read. A range is at most a /24
    /// (IPv4) or a /64 (IPv6) wide.
    /// </summary>
    /// <remarks>
    /// A JSON array without a default of its own, for the reason <c>Acme:Validation</c> gives: the
    /// binder appends an array to a default one.
    /// </remarks>
    public string[]? TrustedProxies { get; set; }
}
