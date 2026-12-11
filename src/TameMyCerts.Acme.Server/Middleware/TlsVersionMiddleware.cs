using System.Diagnostics.CodeAnalysis;
using System.Security.Authentication;
using Microsoft.AspNetCore.Connections.Features;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// Refuses every request whose TLS handshake negotiated a version below TLS 1.2 (RFC 8555 section 6.1
/// with RFC 7525, as updated by RFC 8996: TLS 1.0 and 1.1 MUST NOT be negotiated), on every endpoint
/// and with no opt-out (ADR 0075). The answer is 403 with the <c>tlsVersionUnsupported</c> problem
/// document and carries no <c>Replay-Nonce</c>. A request whose protocol is not reported, as
/// <see cref="SslProtocols.None"/> or with no <see cref="ITlsHandshakeFeature"/> at all, is served:
/// the check fails open.
/// </summary>
/// <remarks>
/// A backstop. The handshake has already happened when a request gets here, so the HTTPS binding is
/// what keeps a legacy version off the wire; this keeps any ACME exchange from running over one when
/// the binding allows it. Sits under the HTTPS check, so it only sees requests that arrived over TLS,
/// and ahead of the trace, the rate limiter and every endpoint. The protocol of every request is
/// written to the Diagnostic Log at Debug, which is how a deployment, and the lab, see that requests
/// report a real protocol and the check is live. A refusal is logged at Information and marked as
/// logged, as the HTTPS refusal is.
/// <para>
/// The first refusal since the process started is also Admin Event
/// <see cref="AdminEvents.LegacyTlsNegotiated"/>: a request can only arrive over a legacy version
/// when the binding or the host's Schannel settings let the handshake through, which is the
/// administrator's to fix (ADR 0075, ADR 0009). One event per process start, whoever the callers
/// are; a write the flood control did not make is tried again on the next refusal.
/// </para>
/// </remarks>
public sealed partial class TlsVersionMiddleware(
    RequestDelegate next,
    AdminEventFloodControl floodControl,
    TimeProvider clock,
    ILogger<TlsVersionMiddleware> logger)
{
    // 1 once the Admin Event of this process start is written, or while it is being written.
    private int _legacyVersionReported;

    // The members are obsolete because the protocols are; they are named here to be refused, never to
    // be negotiated. Obsolescence is a compiler diagnostic, which no SuppressMessage reaches.
#pragma warning disable CS0618, SYSLIB0039
    [SuppressMessage("Security", "CA5397:Do not use deprecated SslProtocols values", Justification = "Named here to be refused, never to be negotiated.")]
    private const SslProtocols BelowTls12 = SslProtocols.Ssl2 | SslProtocols.Ssl3 | SslProtocols.Tls | SslProtocols.Tls11;
#pragma warning restore CS0618, SYSLIB0039

    /// <summary>Passes a request over TLS 1.2 or later, or over a protocol not reported, and refuses any other.</summary>
    public Task InvokeAsync(HttpContext context)
    {
        SslProtocols protocol = context.Features.Get<ITlsHandshakeFeature>()?.Protocol ?? SslProtocols.None;
        string caller = CallerName.Of(context);

        if ((protocol & BelowTls12) == SslProtocols.None)
        {
            Log.Arrived(logger, caller, protocol);
            return next(context);
        }

        Log.Refused(logger, caller, protocol);
        ReportLegacyVersion(context, protocol);

        return AcmeResults.Problem(new AcmeProblem
        {
            Type = AcmeProblemTypes.TlsVersionUnsupported,
            Status = StatusCodes.Status403Forbidden,
            Detail = "The ACME Server is served over TLS 1.2 or later only (RFC 8555 section 6.1, RFC 8996). Connect with TLS 1.2 or TLS 1.3.",
        }.LoggedAtItsSource()).ExecuteAsync(context);
    }

    /// <summary>Writes the Admin Event of the first refusal since the process started.</summary>
    private void ReportLegacyVersion(HttpContext context, SslProtocols protocol)
    {
        if (Interlocked.Exchange(ref _legacyVersionReported, 1) == 1)
        {
            return;
        }

        AdminEvent adminEvent = AdminEvents.LegacyTlsNegotiated.Create(
            AdminEventEnvelope.ForOccurrence(nameof(AdminEvents.LegacyTlsNegotiated), clock.GetUtcNow(), context.TraceIdentifier),
            protocol.ToString());

        if (floodControl.Occur(adminEvent) != AdminEventWriteOutcome.Written)
        {
            Volatile.Write(ref _legacyVersionReported, 0);
        }
    }

    private static partial class Log
    {
        [LoggerMessage(Level = LogLevel.Debug, Message = "A request from {Caller} arrived over the TLS protocol {Protocol}.")]
        public static partial void Arrived(ILogger logger, string caller, SslProtocols protocol);

        [LoggerMessage(Level = LogLevel.Information, Message = "A request from {Caller} arrived over the TLS protocol {Protocol} and is answered 403 tlsVersionUnsupported.")]
        public static partial void Refused(ILogger logger, string caller, SslProtocols protocol);
    }
}
