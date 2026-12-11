using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The transport policy behind tls-alpn-01, asserted where it is decided: port 443, thirty seconds
/// per attempt, acme-tls/1 alone, the operating system's choice of TLS version, and no chain
/// validation of a certificate that is self-signed by design.
/// </summary>
public sealed class TlsAlpnPolicyTests
{
    [Fact]
    public void Connects_to_port_443_within_thirty_seconds_and_requires_TLS_1_2_or_later()
    {
        Assert.Equal(443, TlsAlpnPolicy.Port);
        Assert.Equal(TimeSpan.FromSeconds(30), TlsAlpnPolicy.Timeout);
        Assert.Equal(SslProtocols.Tls12, TlsAlpnPolicy.MinimumProtocol);
    }

    [Fact]
    public void Offers_acme_tls_1_alone_with_the_given_server_name()
    {
        SslClientAuthenticationOptions options = TlsAlpnPolicy.CreateClientOptions("www.example.test");

        Assert.Equal("www.example.test", options.TargetHost);
        Assert.Equal([new SslApplicationProtocol("acme-tls/1")], options.ApplicationProtocols);
    }

    [Fact]
    public void Leaves_the_TLS_version_to_the_operating_system()
    {
        // RFC 8737 §4 forbids a proof over anything below TLS 1.2; that floor is applied to the
        // version negotiated, by the validator, so that a newer version needs no code change here.
        SslClientAuthenticationOptions options = TlsAlpnPolicy.CreateClientOptions("www.example.test");

        Assert.Equal(SslProtocols.None, options.EnabledSslProtocols);
    }

    [Fact]
    public void Validates_no_chain_because_the_Validation_Certificate_is_self_signed_by_design()
    {
        SslClientAuthenticationOptions options = TlsAlpnPolicy.CreateClientOptions("www.example.test");
        using X509Certificate2 selfSigned = new ValidationCertificateBuilder().WithDnsName("www.example.test").Build();

        Assert.Equal(X509RevocationMode.NoCheck, options.CertificateRevocationCheckMode);
        Assert.True(options.RemoteCertificateValidationCallback!(
            this,
            selfSigned,
            null,
            SslPolicyErrors.RemoteCertificateChainErrors | SslPolicyErrors.RemoteCertificateNameMismatch));
    }
}
