using System.Diagnostics.CodeAnalysis;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The transport policy behind <c>tls-alpn-01</c> Validation: what the handshake offers, and the
/// numbers the User Guide states.
/// </summary>
/// <remarks>
/// <para>
/// Kept as a thing of its own, as <see cref="OutboundHttpPolicy"/> is, so that what the
/// documentation promises — port 443, thirty seconds, TLS 1.2 or later — is asserted where it is
/// decided, and the adapter does nothing but hand these options to the TLS stack.
/// </para>
/// <para>
/// Which TLS versions are offered is left to the operating system (<see cref="SslProtocols.None"/>),
/// so that the host's own policy governs and a newer version is taken up without a code change.
/// RFC 8737 §4 forbids accepting a proof over anything below TLS 1.2, and that floor is applied to
/// the version actually negotiated, by <see cref="TlsAlpn01ChallengeValidator"/>: a host that only
/// speaks TLS 1.0 is told so, rather than left with an opaque handshake failure.
/// </para>
/// </remarks>
public static class TlsAlpnPolicy
{
    /// <summary>The application protocol RFC 8737 registers for this Challenge, the only one offered.</summary>
    public const string ApplicationProtocol = "acme-tls/1";

    /// <summary>RFC 8737 §3: "This connection MUST use TCP port 443."</summary>
    public const int Port = 443;

    /// <summary>RFC 8737 §4: an ACME server "MUST only negotiate TLS 1.2 or higher".</summary>
    [SuppressMessage(
        "Security",
        "CA5398:Avoid hardcoded SslProtocols values",
        Justification = "A floor, never a configuration: no handshake is given this value, which offers SslProtocols.None " +
            "(the operating system's choice). TlsAlpn01ChallengeValidator compares the negotiated version with it, " +
            "because RFC 8737 §4 forbids accepting a proof over anything below TLS 1.2.")]
    public const SslProtocols MinimumProtocol = SslProtocols.Tls12;

    /// <summary>
    /// Per attempt: name resolution, the connection and the handshake together. Retries, not a
    /// longer wait, are how a slow network is accommodated.
    /// </summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The handshake offered to a server owner's host: <c>acme-tls/1</c> alone, the given server
    /// name, the operating system's choice of TLS versions, and no chain validation — the
    /// Validation Certificate is self-signed by design, and its signature is not what proves
    /// anything (RFC 8737 §4).
    /// </summary>
    [SuppressMessage(
        "Security",
        "CA5359:Do Not Disable Certificate Validation",
        Justification = "Deliberate: RFC 8737 §4 says the Validation Certificate is self-signed and that its " +
            "signature is not what is checked. What proves control is the certificate's content, judged by " +
            "TlsAlpn01ChallengeValidator after the handshake.")]
    public static SslClientAuthenticationOptions CreateClientOptions(string serverName) => new()
    {
        TargetHost = serverName,
        ApplicationProtocols = [new SslApplicationProtocol(ApplicationProtocol)],
        EnabledSslProtocols = SslProtocols.None,
        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        RemoteCertificateValidationCallback = (_, _, _, _) => true,
    };
}
