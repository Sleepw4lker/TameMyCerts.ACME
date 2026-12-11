using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// <c>tls-alpn-01</c> (RFC 8737): completes a TLS handshake with the Identifier on port 443,
/// offering only the <c>acme-tls/1</c> protocol, and judges the Validation Certificate presented.
/// </summary>
/// <remarks>
/// <para>
/// Port 443 exclusively, as RFC 8737 §3 requires, and no setting. A DNS name is resolved here and
/// its first IPv6 and then its first IPv4 address tried, as <c>http-01</c> does; an IP Identifier is
/// connected to directly (RFC 8738 §4), with the
/// reverse-mapping name as server name indication (RFC 8738 §6).
/// </para>
/// <para>
/// The addresses go through <see cref="ValidationTargetPolicy"/> before the connection is made, as
/// they do for <c>http-01</c>: a Challenge cannot aim the ACME Server at an address that could not
/// be a server owner's host (ADR 0044). There are no redirects here, so nothing narrows what a
/// failed attempt reports.
/// </para>
/// <para>
/// A handshake that fails, negotiates another protocol or none, uses a TLS version below 1.2, or
/// presents no certificate is a <c>tls</c> problem: the host was reached, and the TLS listener is
/// what to look at. A certificate that fails a content check is <c>unauthorized</c>, as a wrong
/// <c>http-01</c> body is. One attempt has thirty seconds for resolution, connection and handshake
/// together, and each connection ten of them (<see cref="AddressFallback"/>). The thirty seconds run
/// on the <see cref="TimeProvider"/> the validator is given.
/// </para>
/// </remarks>
public sealed class TlsAlpn01ChallengeValidator(
    ITlsAlpnProbe probe,
    IAddressResolver resolver,
    ValidationTargetPolicy targets,
    TimeProvider clock)
    : IChallengeValidator
{
    /// <summary>The challenge type on the wire.</summary>
    public const string ChallengeType = "tls-alpn-01";

    private readonly TimeProvider _clock = clock;

    /// <inheritdoc/>
    public string Type => ChallengeType;

    /// <summary>Anything a TLS connection can be made to: a DNS name or an IP address, but not a wildcard.</summary>
    public bool Supports(Identifier identifier) => !identifier.IsWildcard;

    /// <inheritdoc/>
    public async Task<ChallengeValidationOutcome> ValidateAsync(
        ChallengeValidationRequest request,
        CancellationToken cancellationToken)
    {
        Identifier identifier = request.Identifier;
        string target = identifier.HostLiteral + ":" + TlsAlpnPolicy.Port;
        byte[] expectedDigest = KeyAuthorization.Digest(request.KeyAuthorization);
        using ValidationAttemptBudget budget = new(_clock, TlsAlpnPolicy.Timeout, cancellationToken);

        TlsAlpnHandshake handshake;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            IReadOnlyList<IPAddress> resolved = await AddressesOfAsync(identifier, budget.Token).ConfigureAwait(false);

            if (resolved.Count is 0)
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Connection,
                    $"{identifier.Value} has no address a TLS connection could be made to.");
            }

            IReadOnlyList<IPAddress> permitted = targets.Permitted(resolved, ValidationTargetKind.Connection);

            if (permitted.Count is 0)
            {
                // Every address was refused, so the first one has a refusal to report.
                return ChallengeValidationOutcome.Refused(
                    AcmeProblemTypes.Connection,
                    targets.RefusalFor(identifier, resolved[0], ValidationTargetKind.Connection)!);
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            handshake = await probe
                .HandshakeAsync(
                    new TlsAlpnTarget(identifier.Value, TlsAlpnPolicy.Port, ServerNameFor(identifier), permitted, budget, budget.Connection),
                    budget.Step(ValidationStep.TlsHandshake, TlsAlpnPolicy.Timeout))
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (
            exception is SocketException or AuthenticationException or IOException or OperationCanceledException
            && budget.Classify(exception) is { CutOff: not ValidationAttemptCutOff.Caller } ended)
        {
            // What the platform says goes to the Diagnostic Log; the detail has fixed words (ADR 0086).
            ChallengeValidationOutcome failure = exception switch
            {
                SocketException => ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Connection,
                    $"Connecting to {target} failed: {ended.Detail}.",
                    exception),
                AuthenticationException => ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Tls,
                    $"The TLS handshake with {target} failed.",
                    exception),
                IOException => ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Tls,
                    $"The connection to {target} broke off during the TLS handshake.",
                    exception),
                _ => ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Connection,
                    $"{target} did not complete a TLS handshake within {TlsAlpnPolicy.Timeout.TotalSeconds:0} seconds."),
            };

            return failure.Classed(ended.Class, budget.Connection);
        }

        // The host completed a handshake: whatever is wrong from here on is in what it presented.
        ChallengeValidationOutcome judged = Judge(target, handshake, identifier, expectedDigest);

        return judged.Classed(judged.Succeeded ? ValidationAttemptClass.Success : ValidationAttemptClass.Tls, budget.Connection);
    }

    private static ChallengeValidationOutcome Judge(string target, TlsAlpnHandshake handshake, Identifier identifier, byte[] expectedDigest)
    {
        if (!string.Equals(handshake.NegotiatedProtocol, TlsAlpnPolicy.ApplicationProtocol, StringComparison.Ordinal))
        {
            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Tls,
                $"{target} did not negotiate the {TlsAlpnPolicy.ApplicationProtocol} protocol. " +
                "The host does not answer tls-alpn-01, or another TLS server is answering on port 443.");
        }

        if (handshake.TlsVersion < TlsAlpnPolicy.MinimumProtocol)
        {
            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Tls,
                $"{target} negotiated {handshake.TlsVersion}, which is below TLS 1.2; RFC 8737 requires TLS 1.2 or later.");
        }

        if (handshake.Certificate is null)
        {
            return ChallengeValidationOutcome.Failure(AcmeProblemTypes.Tls, $"{target} presented no certificate.");
        }

        X509Certificate2 certificate;

        try
        {
            certificate = DerCertificate.Load(handshake.Certificate);
        }
        catch (CryptographicException)
        {
            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Tls,
                $"{target} presented a certificate that cannot be read.");
        }

        using (certificate)
        {
            return ValidationCertificate.Judge(certificate, identifier, expectedDigest, target);
        }
    }

    /// <summary>The server name indication: the name itself, or the reverse mapping of an address (RFC 8738 §6).</summary>
    private static string ServerNameFor(Identifier identifier) =>
        identifier.Type is IdentifierType.Ip ? ReverseDnsName.For(IPAddress.Parse(identifier.Value)) : identifier.Value;

    /// <summary>
    /// The addresses the handshake may go to. An <c>ip</c> Identifier is its own address and is
    /// not resolved, which is what RFC 8738 §4 requires.
    /// </summary>
    private async Task<IReadOnlyList<IPAddress>> AddressesOfAsync(
        Identifier identifier,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return identifier.Type is IdentifierType.Ip
            ? [IPAddress.Parse(identifier.Value)]
            : await resolver.AddressesOfAsync(identifier.Value, cancellationToken).ConfigureAwait(false);
    }
}
