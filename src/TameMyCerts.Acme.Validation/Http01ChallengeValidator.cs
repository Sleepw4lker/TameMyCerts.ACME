using System.Net;
using System.Net.Sockets;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// <c>http-01</c> (RFC 8555 §8.3): fetches the key authorization from the well-known path on the
/// Identifier, over port 80.
/// </summary>
/// <remarks>
/// <para>
/// Port 80 exclusively for the first hop: the URL carries no port, and the scheme fixes it. Up to
/// ten redirects are followed, to HTTPS included — a hardened web server that redirects to a
/// certificate it does not have yet is exactly the server this is for, and certificate errors are
/// ignored by the transport — but only to <c>http</c> or <c>https</c> on port 80 or 443, as
/// Boulder does, so that a redirect cannot point the ACME Server at an arbitrary port on an
/// internal host.
/// </para>
/// <para>
/// Every hop is resolved here and its addresses put through <see cref="ValidationTargetPolicy"/>
/// before anything is fetched, the first request and each redirect alike, so that a Challenge
/// cannot aim the ACME Server at an address that could not be a server owner's host (ADR 0044).
/// The fetch then goes to one of those addresses and nowhere else, so a name cannot resolve to
/// something else between the judgement and the connection.
/// </para>
/// <para>
/// What a problem detail may name follows from the same reasoning. The first hop is the
/// Identifier's own host, so what it answered is a server owner's news about their own server and
/// is reported in full. A redirect leads wherever the host that answered said, so after a redirect
/// a detail names neither the URL reached nor the status it returned: a Challenge is not a window
/// onto what the ACME Server can reach and the Account cannot. The whole chain is in the
/// Diagnostic Log either way.
/// </para>
/// <para>
/// One attempt has thirty seconds in total, redirects included, and each connection ten of them; the
/// first IPv6 address is connected to and, if that fails, the first IPv4 address
/// (<see cref="AddressFallback"/>). The thirty seconds run on the <see cref="TimeProvider"/> the
/// validator is given. The body is compared after trimming, because web servers append a newline
/// and clients do not always strip one.
/// </para>
/// </remarks>
public sealed class Http01ChallengeValidator(
    IOutboundHttpProbe probe,
    IAddressResolver resolver,
    ValidationTargetPolicy targets,
    TimeProvider clock)
    : IChallengeValidator
{
    /// <summary>The challenge type on the wire.</summary>
    public const string ChallengeType = "http-01";

    private const string WellKnownPath = "/.well-known/acme-challenge/";

    private readonly TimeProvider _clock = clock;

    /// <inheritdoc/>
    public string Type => ChallengeType;

    /// <summary>Anything that can be fetched: a DNS name or an IP address, but not a wildcard.</summary>
    public bool Supports(Identifier identifier) => !identifier.IsWildcard;

    /// <inheritdoc/>
    public async Task<ChallengeValidationOutcome> ValidateAsync(
        ChallengeValidationRequest request,
        CancellationToken cancellationToken)
    {
        Uri uri = UriFor(request.Identifier, request.Token);
        using ValidationAttemptBudget budget = new(_clock, OutboundHttpPolicy.Timeout, cancellationToken);

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            ChallengeValidationOutcome outcome = await FollowAsync(request.Identifier, uri, request.KeyAuthorization, budget)
                .ConfigureAwait(false);

            return outcome.Classed(outcome.Class, budget.Connection);
        }
        catch (Exception exception) when (
            exception is HttpRequestException or IOException or SocketException or OperationCanceledException
            && budget.Classify(exception) is { CutOff: not ValidationAttemptCutOff.Caller } ended)
        {
            // A transport failure; a body that broke off or was not valid chunked encoding; or a name
            // that does not resolve, which arrives as a SocketException because resolution happens
            // here rather than inside the HTTP stack. The transport's message is platform text, so
            // the detail has fixed words and the exception goes to the Diagnostic Log (ADR 0086).
            ChallengeValidationOutcome failure = ended.CutOff is ValidationAttemptCutOff.None
                ? ChallengeValidationOutcome.Failure(AcmeProblemTypes.Connection, $"Fetching {uri} failed: {ended.Detail}.", exception)
                : ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Connection,
                    $"Fetching {uri} timed out after {OutboundHttpPolicy.Timeout.TotalSeconds:0} seconds.");

            return failure.Classed(ended.Class, budget.Connection);
        }
    }

    private async Task<ChallengeValidationOutcome> FollowAsync(
        Identifier identifier,
        Uri first,
        string keyAuthorization,
        ValidationAttemptBudget budget)
    {
        Uri uri = first;
        bool redirected = false;

        for (int redirects = 0; ; redirects++)
        {
            if (UnresolvableNameFault(uri) is { } fault)
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Connection,
                    redirected
                        ? $"Fetching {first} followed a redirect to a host name DNS cannot resolve: {fault}."
                        : $"{identifier.Value} is not a name DNS can resolve: {fault}.");
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            IReadOnlyList<IPAddress> resolved = await AddressesOfAsync(uri, budget.Token).ConfigureAwait(false);

            if (resolved.Count is 0)
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Connection,
                    redirected
                        ? $"Fetching {first} followed a redirect to a host with no address."
                        : $"{identifier.Value} has no address the key authorization could be fetched from.");
            }

            IReadOnlyList<IPAddress> permitted = targets.Permitted(resolved, ValidationTargetKind.Connection);

            if (permitted.Count is 0)
            {
                return RefusedTarget(identifier, first, resolved[0], redirected);
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            OutboundHttpResponse response = await probe
                .FetchAsync(
                    new OutboundHttpTarget(uri, permitted, budget, budget.Connection),
                    budget.Step(ValidationStep.HttpFetch, OutboundHttpPolicy.Timeout))
                .ConfigureAwait(false);

            // The host answered: whatever is wrong from here on is in what it answered.
            if (!IsRedirect(response.StatusCode))
            {
                return Answered(Judge(first, redirected, response, keyAuthorization));
            }

            if (redirects == OutboundHttpPolicy.MaximumRedirects)
            {
                return Answered(ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.IncorrectResponse,
                    $"Fetching {first} redirected more than {OutboundHttpPolicy.MaximumRedirects} times."));
            }

            if (response.Location is null || !Uri.TryCreate(uri, response.Location, out Uri? target))
            {
                return Answered(ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.IncorrectResponse,
                    redirected
                        ? $"Fetching {first} followed a redirect that answered without a usable Location header."
                        : $"Fetching {uri} answered {response.StatusCode} without a usable Location header."));
            }

            if (!IsPermittedRedirectTarget(target))
            {
                return Answered(ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.IncorrectResponse,
                    redirected
                        ? $"Fetching {first} followed a redirect to a URL that is not http or https on port 80 or 443."
                        : $"Fetching {uri} redirected to {target}, which is not http or https on port 80 or 443."));
            }

            uri = target;
            redirected = true;
        }
    }

    /// <summary>
    /// Why a hop's host is a name DNS cannot resolve, or <see langword="null"/> when it can be
    /// resolved or is an address. A URL may hold a host name longer than DNS allows, which the
    /// platform's resolver refuses with an exception that is not a resolution failure, or an
    /// internationalized name with no ASCII form, which the HTTP stack refuses the same way. The
    /// limits apply to the ASCII form: the name DNS is asked for, and the one the request names.
    /// </summary>
    private static string? UnresolvableNameFault(Uri uri)
    {
        if (uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.Basic))
        {
            return null;
        }

        try
        {
            return DnsNameLimits.LengthFaultOf(uri.IdnHost);
        }
        catch (UriFormatException)
        {
            return "it has no ASCII form under the rules for internationalized names";
        }
    }

    /// <summary>
    /// The addresses a hop may go to. An address literal is used as it is, which is what RFC 8738
    /// §4 requires of an <c>ip</c> Identifier: its DNS resolution step is skipped and the address
    /// used for validation is the Identifier itself.
    /// </summary>
    private async Task<IReadOnlyList<IPAddress>> AddressesOfAsync(Uri uri, CancellationToken cancellationToken)
    {
        // Uri.Host keeps the brackets RFC 8738 §5 puts around an IPv6 literal in a URL.
        // Stryker disable once Conditional: IPAddress.TryParse accepts the brackets, and no DNS name carries one
        string host = uri.HostNameType is UriHostNameType.IPv6 ? uri.Host.Trim('[', ']') : uri.Host;

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return IPAddress.TryParse(host, out IPAddress? literal)
            ? [literal]
            : await resolver.AddressesOfAsync(host, cancellationToken).ConfigureAwait(false);
    }

    private ChallengeValidationOutcome RefusedTarget(
        Identifier identifier,
        Uri first,
        IPAddress address,
        bool redirected)
    {
        if (redirected)
        {
            return ChallengeValidationOutcome.Refused(
                AcmeProblemTypes.Connection,
                $"Fetching {first} followed a redirect to a host this ACME Server does not validate against.");
        }

        // Every address was refused, so the first one has a refusal to report.
        return ChallengeValidationOutcome.Refused(
            AcmeProblemTypes.Connection,
            targets.RefusalFor(identifier, address, ValidationTargetKind.Connection)!);
    }

    private static ChallengeValidationOutcome Judge(
        Uri first,
        bool redirected,
        OutboundHttpResponse response,
        string keyAuthorization)
    {
        if (response.StatusCode is not 200)
        {
            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.IncorrectResponse,
                redirected
                    ? $"Fetching {first} followed a redirect that did not answer 200."
                    : $"Fetching {first} answered {response.StatusCode} rather than 200.");
        }

        // The size of what a redirect led to is not the client's to learn: only equality is (ADR 0044).
        if (response.Oversized && !redirected)
        {
            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Unauthorized,
                $"The response at {first} is larger than {OutboundHttpPolicy.MaximumResponseBytes} bytes, so it " +
                "is not the key authorization. A web server serving a default page or an error page for this " +
                "path is the usual cause.");
        }

        if (response.Oversized || !string.Equals(response.Body.Trim(), keyAuthorization, StringComparison.Ordinal))
        {
            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Unauthorized,
                $"The key authorization at {first} is not the one for this Account and Challenge. " +
                "Check that the response was published by the client holding this Account's key.");
        }

        return ChallengeValidationOutcome.Success;
    }

    /// <summary>A failure in what a host answered is an <see cref="ValidationAttemptClass.HttpAnswer"/>; a success stays one.</summary>
    private static ChallengeValidationOutcome Answered(ChallengeValidationOutcome outcome) =>
        outcome.Succeeded ? outcome : outcome with { Class = ValidationAttemptClass.HttpAnswer };

    private static bool IsRedirect(int statusCode) => statusCode is 301 or 302 or 303 or 307 or 308;

    private static bool IsPermittedRedirectTarget(Uri target) =>
        (target.Scheme == Uri.UriSchemeHttp || target.Scheme == Uri.UriSchemeHttps) && target.Port is 80 or 443;

    /// <summary>The well-known URL, with an IPv6 address bracketed as a URL host requires (RFC 8738 §5).</summary>
    private static Uri UriFor(Identifier identifier, string token) =>
        new("http://" + identifier.HostLiteral + WellKnownPath + token, UriKind.Absolute);
}
