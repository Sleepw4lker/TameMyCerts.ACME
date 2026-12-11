using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Text;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The transport policy behind <c>http-01</c> Validation, applied to the <see cref="HttpClient"/>
/// the adapter fetches with.
/// </summary>
/// <remarks>
/// Kept as a thing of its own rather than inlined in the composition root so that the numbers a
/// server owner's documentation states — ten redirects, thirty seconds, the body cap — are asserted
/// where they are decided. Redirects are followed by <see cref="Http01ChallengeValidator"/>
/// rather than by the handler, so that where a redirect may lead is decided and tested there. For
/// the same reason the handler resolves nothing: which addresses a hop may reach is decided there
/// too, and <see cref="PinnedAddressConnector"/> connects to one of them.
/// </remarks>
public static class OutboundHttpPolicy
{
    /// <summary>RFC 8555 §8.3 asks for redirects to be followed; ten is where a loop is called one.</summary>
    public const int MaximumRedirects = 10;

    /// <summary>
    /// A key authorization is under a hundred characters. A response much larger than this is
    /// not one, and reading it to find out would let a server owner's host feed the ACME Server
    /// as much as it liked.
    /// </summary>
    public const long MaximumResponseBytes = 4096;

    /// <summary>
    /// Per attempt, redirects included. Retries, not a longer wait, are how a slow network is
    /// accommodated. The client's own timeout is set to the same value as a backstop per hop.
    /// </summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Where one fetch may connect, carried on the request so that <see cref="PinnedAddressConnector"/>
    /// dials an address <see cref="ValidationTargetPolicy"/> has already permitted instead of
    /// resolving the URL's host for itself.
    /// </summary>
    public static readonly HttpRequestOptionsKey<IReadOnlyList<IPAddress>> Addresses =
        new("TameMyCerts.Acme.Validation.Addresses");

    /// <summary>
    /// Where <see cref="PinnedAddressConnector"/> reports which address it connected to, carried on
    /// the request when the fetch has one (<see cref="Ports.OutboundHttpTarget.Report"/>).
    /// </summary>
    public static readonly HttpRequestOptionsKey<ConnectionReport> Report =
        new("TameMyCerts.Acme.Validation.Report");

    /// <summary>
    /// The attempt's budget, which <see cref="PinnedAddressConnector"/> gives each connection's
    /// limit from, carried on the request when the fetch has one (<see cref="Ports.OutboundHttpTarget.Budget"/>).
    /// </summary>
    public static readonly HttpRequestOptionsKey<ValidationAttemptBudget> Budget =
        new("TameMyCerts.Acme.Validation.Budget");

    /// <summary>
    /// The product token of the <c>User-Agent</c> every fetch sends, before the version.
    /// </summary>
    public const string ProductName = "TameMyCerts-ACME-Server";

    /// <summary>
    /// Applies the timeout, and the headers every fetch sends, to the client the adapter fetches with.
    /// </summary>
    /// <remarks>
    /// Every request, the first and each redirect hop alike, names the product and its major and
    /// minor version, so that a server owner can let Validation through a web application firewall
    /// and pick it out of the logs, as Windows' own CRL fetches name themselves
    /// <c>Microsoft-CryptoAPI/10.0</c>. Major and minor only: the request goes to any host an ACME
    /// client names, which learns neither the patch, the build nor the commit, as the landing page
    /// names no version at all. Nothing else identifies the deployment: no host name, no URL,
    /// nothing configurable. It sends <c>Accept: */*</c> because some firewalls, mod_security
    /// among them, refuse a request without one, which is why Boulder sends it too (#1255). No
    /// <c>Referer</c>.
    /// </remarks>
    /// <param name="client">The client the adapter fetches with.</param>
    /// <param name="productVersion">
    /// The assembly version behind the version the service reports elsewhere; only its major and
    /// minor are sent.
    /// </param>
    public static void Configure(HttpClient client, Version productVersion)
    {
        client.Timeout = Timeout;
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue(ProductName, productVersion.ToString(2)));
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("*/*"));
    }

    /// <summary>
    /// Reads a body up to the cap, and one byte more to tell whether there was more.
    /// </summary>
    /// <remarks>
    /// A body over the cap is an answer, a default site or an error page, not a failure to get
    /// one, so it is reported rather than thrown as <see cref="HttpClient.MaxResponseContentBufferSize"/>
    /// would (#60). A byte order mark is dropped, as a file saved by Notepad carries one; the
    /// declared charset is not consulted, because a key authorization is ASCII.
    /// </remarks>
    /// <param name="content">The response's content, read from the stream rather than buffered.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>The body within the cap, and whether there was more.</returns>
    public static async Task<OutboundHttpBody> ReadBodyAsync(HttpContent content, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(content);

        byte[] buffer = new byte[MaximumResponseBytes + 1];
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        Stream stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await using (stream.ConfigureAwait(false))
        {
            int read = await stream
                .ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken)
                .ConfigureAwait(false);
            int kept = (int)Math.Min(read, MaximumResponseBytes);

            using StreamReader reader = new(
                new MemoryStream(buffer, 0, kept),
                Encoding.UTF8,
                detectEncodingFromByteOrderMarks: true);

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return new OutboundHttpBody(
                await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false),
                read > MaximumResponseBytes);
        }
    }

    /// <summary>
    /// Ignores certificate errors: the server owner is, after all, in the middle of obtaining the
    /// certificate that would fix them.
    /// </summary>
    /// <remarks>
    /// Uses no proxy, whatever <c>HTTP_PROXY</c> or the system settings say (ADR 0064). A proxy
    /// would choose the address it connects to, so the address judged would no longer be the
    /// address dialled; and <see cref="PinnedAddressConnector"/>, asked for the proxy's endpoint,
    /// would dial the vetted address on the proxy's port.
    /// <para>
    /// Keeps no connection for a later fetch (#921). The handler pools connections by scheme, host
    /// and port and calls <see cref="PinnedAddressConnector"/> only to open one, so a pooled
    /// connection would carry a fetch to the address vetted for an earlier one, which the name may
    /// no longer resolve to or the deny list may since refuse. A lifetime of zero closes each
    /// connection once its response has been read, so every fetch dials what was vetted for it.
    /// </para>
    /// </remarks>
    [SuppressMessage(
        "Security",
        "CA5359:Do Not Disable Certificate Validation",
        Justification = "Deliberate: RFC 8555 §8.3 lets an http-01 redirect lead to HTTPS, and Boulder ignores " +
            "certificate errors there because the server owner is still obtaining the certificate. Redirects are " +
            "confined to ports 80 and 443 by Http01ChallengeValidator.")]
    public static SocketsHttpHandler CreateHandler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,
        PooledConnectionLifetime = TimeSpan.Zero,
        ConnectCallback = PinnedAddressConnector.ConnectAsync,
        SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
        },
    };
}
