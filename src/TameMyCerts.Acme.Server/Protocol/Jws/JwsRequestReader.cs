using System.Buffers.Text;
using System.Text;
using System.Text.Json;
using Microsoft.Net.Http.Headers;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Protocol.Jws;

/// <summary>
/// Reads and verifies the JWS every POST carries (RFC 8555 §6.2), which is the layer every later
/// request passes through.
/// </summary>
/// <remarks>
/// <para>
/// Checks run in Boulder's order, because clients have been written against it: algorithm, key,
/// signature, nonce, URL. The signature is verified before the nonce is consumed, so a request
/// that fails verification does not burn the nonce it named — and a client that fixes its request
/// can retry with the nonce it already holds.
/// </para>
/// <para>
/// Two details are load-bearing for clients. <c>badSignatureAlgorithm</c> carries the accepted
/// algorithms, which simple-acme reads to fall back. <c>badNonce</c> carries Boulder's exact
/// detail wording, because acme.sh string-matches the detail and ignores the type. The list is
/// what this host can verify: ML-DSA only where CNG has post-quantum support, and an algorithm
/// left off it is refused like one the release does not know (ADR 0113).
/// </para>
/// <para>
/// This is also where failing to verify is counted, per client address, because this is the one
/// place every POST passes through and there is no Account to count it against — establishing one
/// is what failed (ADR 0049). The window is looked at before the body is read, so that a caller
/// already over it is refused without the parsing and signature work being done, and a permit is
/// taken afterwards only if the request did in fact fail. Taking it decides: a failure that finds
/// no permit left, because requests in flight together spent the window meanwhile, is answered
/// <c>rateLimited</c> like one refused unread. A stale nonce is not counted: RFC 8555
/// §6.5 requires the client to retry, so a busy correct client produces them steadily and must
/// not be throttled for it.
/// </para>
/// <para>
/// It is also where a POST's response gets its <c>Replay-Nonce</c>, because only here is it known
/// whether the request consumed one (ADR 0065). One that did gets the next for nothing: the nonce
/// table is no larger for it. A <c>badNonce</c> refusal consumed none, so its fresh nonce, which
/// the client's retry is signed with, spends a permit from the nonce limit newNonce counts
/// against; with none left the answer is <c>rateLimited</c> and carries no nonce. A request the
/// verification failure limit refuses carries none either, read or unread. Every other refusal
/// carries one, and is bounded by the verification failure limit instead.
/// </para>
/// </remarks>
public sealed class JwsRequestReader(
    NonceStore nonces,
    AccountStore accounts,
    AcmeUrls urls,
    VerificationFailureRateLimiter failures,
    NonceRateLimiter nonceLimit,
    ClientFailureMonitor clientFailures,
    IKeyAlgorithmSupport keySupport)
{
    /// <summary>The media type every POST must be sent as (RFC 8555 §6.2).</summary>
    public const string ContentType = "application/jose+json";

    /// <summary>
    /// Reads the request's JWS, verifies it, spends its nonce, and loads the Account it names, or
    /// returns the problem document that refuses it. Puts the response's nonce on it, unless a rate
    /// limit refused the request before its nonce was consumed.
    /// </summary>
    /// <param name="context">The request, whose body is the JWS.</param>
    /// <param name="keySource">Where the signing key must come from for this resource.</param>
    /// <param name="cancellationToken">Cancels reading the body and the database work.</param>
    public async Task<JwsReadResult> ReadAsync(
        HttpContext context,
        JwsKeySource keySource,
        CancellationToken cancellationToken)
    {
        string address = AcmeRateLimiter.AddressOf(context);

        // A caller already over the verification failure limit is refused before its JWS is read;
        // a failure other than a bad nonce takes a permit before it is answered, and is refused if
        // there was none. Either refusal is told how long is left in the window (ADR 0049).
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        FailureLimitOutcome<JwsReadResult> read = await failures
            .CountFailureAsync(
                address,
                readCancellation => ReadVerifyingAsync(context, keySource, readCancellation),
                IsCountedFailure,
                cancellationToken)
            .ConfigureAwait(false);

        if (read.IsRefused)
        {
            return JwsReadResult.Refused(read.Refusal);
        }

        JwsReadResult result = read.Result;

        if (!result.IsVerified && string.Equals(result.Problem.Type, AcmeProblemTypes.BadNonce, StringComparison.Ordinal))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            if (await nonceLimit.RefusalAsync(address, cancellationToken).ConfigureAwait(false) is { } refusal)
            {
                return JwsReadResult.Refused(refusal);
            }
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await ReplayNonce.IssueAsync(context, nonces, cancellationToken).ConfigureAwait(false);

        if (result.IsVerified && result.Request.Account is { } account)
        {
            AcmeRequestContext.RememberAccount(context, account.Id);

            // The address an Admin Event about the Account's persistent failures names (ADR 0009).
            clientFailures.NoteSourceAddress(account.Id, RequestOrigin.Of(context).SourceAddress);
        }

        return result;
    }

    /// <summary>
    /// Whether a read is a failure the verification failure limit counts: any refusal but a bad
    /// nonce, which the nonce limit counts instead (ADR 0065).
    /// </summary>
    private static bool IsCountedFailure(JwsReadResult result) =>
        !result.IsVerified && !string.Equals(result.Problem.Type, AcmeProblemTypes.BadNonce, StringComparison.Ordinal);

    private async Task<JwsReadResult> ReadVerifyingAsync(
        HttpContext context,
        JwsKeySource keySource,
        CancellationToken cancellationToken)
    {
        HttpRequest request = context.Request;

        if (!MediaTypeHeaderValue.TryParse(request.ContentType, out MediaTypeHeaderValue? mediaType)
            || !string.Equals(mediaType.MediaType.Value, ContentType, StringComparison.OrdinalIgnoreCase))
        {
            return Refuse(
                AcmeProblemTypes.Malformed,
                StatusCodes.Status415UnsupportedMediaType,
                $"Content-Type must be {ContentType}.");
        }

        string body;

        using (StreamReader reader = new(request.Body, Encoding.UTF8))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            body = await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await VerifyAsync(body, keySource, urls.ForRequest(request), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Verifies the inner JWS of a key rollover (RFC 8555 §7.3.5): the payload of a request
    /// already verified, signed by the key the Account is to become. The signed <c>url</c> must be
    /// the outer request's, and no nonce is asked for or consumed.
    /// </summary>
    public Task<JwsReadResult> ReadInnerAsync(string body, string expectedUrl, CancellationToken cancellationToken) =>
        VerifyAsync(body, JwsKeySource.NewAccountKey, expectedUrl, cancellationToken);

    private async Task<JwsReadResult> VerifyAsync(
        string body,
        JwsKeySource keySource,
        string expectedUrl,
        CancellationToken cancellationToken)
    {
        bool inner = keySource is JwsKeySource.NewAccountKey;
        string subject = inner ? "The inner JWS" : "The request body";

        JwsEnvelope? envelope = Deserialize<JwsEnvelope>(body);

        if (envelope?.Protected is null || envelope.Payload is null || envelope.Signature is null)
        {
            return Malformed(
                $"{subject} must be a flattened JWS JSON object with 'protected', 'payload' and 'signature'.");
        }

        if (envelope.Header is not null)
        {
            return Malformed("The JWS must not carry an unprotected 'header'.");
        }

        if (!StrictBase64Url.IsValid(envelope.Protected) || !StrictBase64Url.IsValid(envelope.Payload) || !StrictBase64Url.IsValid(envelope.Signature))
        {
            return Malformed("'protected', 'payload' and 'signature' must be base64url, unpadded and without white space (RFC 7515 §2).");
        }

        JwsProtectedHeader? header = Deserialize<JwsProtectedHeader>(Base64Url.DecodeFromChars(envelope.Protected));

        if (header is null)
        {
            return Malformed("The JWS protected header is not a JSON object.");
        }

        if (header.Crit.ValueKind is not JsonValueKind.Undefined)
        {
            // The ACME Server understands no JWS extension, so whatever 'crit' lists is one it does
            // not (RFC 7515 §4.1.11). Checked before the signature and the nonce, so that the
            // refusal spends neither.
            return Malformed("The JWS protected header must not carry 'crit': the ACME Server supports no JWS extensions.");
        }

        IReadOnlyList<string> accepted = JwsAlgorithms.NamesAcceptedWith(keySupport);

        if (header.Alg is null
            || !JwsAlgorithms.TryParse(header.Alg, out JwsAlgorithm algorithm)
            || !JwsAlgorithms.IsAcceptedWith(algorithm, keySupport))
        {
            return Refuse(
                AcmeProblemTypes.BadSignatureAlgorithm,
                StatusCodes.Status400BadRequest,
                header.Alg is null
                    ? "The JWS protected header has no 'alg'."
                    : $"JWS signature algorithm '{ProblemDetail.Echo(header.Alg)}' is not supported.",
                accepted);
        }

        if (header.Jwk is not null && header.Kid is not null)
        {
            return Malformed("The JWS protected header must carry either 'jwk' or 'kid', not both.");
        }

        if (header.Jwk is null && header.Kid is null)
        {
            return Malformed("The JWS protected header must carry either 'jwk' or 'kid'.");
        }

        if (keySource is JwsKeySource.EmbeddedKey && header.Jwk is null)
        {
            return Malformed(
                "This resource takes the signing key in 'jwk'; 'kid' is for requests by an existing Account.");
        }

        if (inner && header.Jwk is null)
        {
            return Malformed(
                "The inner JWS of a key rollover takes the new key in 'jwk'; the Account is named in its payload, not in 'kid'.");
        }

        if (keySource is JwsKeySource.ExistingAccount && header.Kid is null)
        {
            return Malformed("This resource takes the Account's URL in 'kid'; 'jwk' is for registering a key.");
        }

        AccountKey key;
        Account? account = null;

        if (header.Jwk is not null)
        {
            // A key that only proves possession of a certificate's private key (revokeCert) can be
            // as weak as the template that issued it; a key that becomes an Account keeps the floor.
            AccountKeyParseResult parsed = keySource is JwsKeySource.ExistingAccountOrEmbeddedKey
                ? AccountKey.ParseCertificateKey(header.Jwk.Value)
                : AccountKey.Parse(header.Jwk.Value);

            if (!parsed.IsValid)
            {
                return Refuse(AcmeProblemTypes.BadPublicKey, StatusCodes.Status400BadRequest, parsed.Failure);
            }

            key = parsed.Key;
        }
        else
        {
            // One of the two is present, and it is not 'jwk'.
            string kid = header.Kid!;
            string? accountId = urls.AccountIdOf(kid);

            if (accountId is null)
            {
                return Malformed($"'kid' ('{ProblemDetail.Echo(kid)}') is not an account URL of this ACME Server.");
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            account = await accounts.FindByIdAsync(accountId, cancellationToken).ConfigureAwait(false);

            if (account is null)
            {
                return Refuse(
                    AcmeProblemTypes.AccountDoesNotExist,
                    StatusCodes.Status400BadRequest,
                    $"No Account exists at '{ProblemDetail.Echo(kid)}'.");
            }

            key = AccountKey.FromCanonicalJwk(account.PublicKey);
        }

        if (key.Algorithm != algorithm)
        {
            // A key binds one algorithm, the one an AKP JWK states in its own 'alg' (ADR 0113). A
            // key whose algorithm this host cannot verify is not pointed to it as the fix.
            return Refuse(
                AcmeProblemTypes.BadSignatureAlgorithm,
                StatusCodes.Status400BadRequest,
                JwsAlgorithms.IsAcceptedWith(key.Algorithm, keySupport)
                    ? $"JWS signature algorithm '{header.Alg}' does not match the key; use '{JwsAlgorithms.NameOf(key.Algorithm)}'."
                    : $"JWS signature algorithm '{header.Alg}' does not match the key, which signs with '{JwsAlgorithms.NameOf(key.Algorithm)}', and this host cannot verify that; use a key of an algorithm listed.",
                accepted);
        }

        byte[] signingInput = Encoding.ASCII.GetBytes(envelope.Protected + "." + envelope.Payload);

        if (!key.Verify(signingInput, Base64Url.DecodeFromChars(envelope.Signature)))
        {
            return Malformed(inner ? "Inner JWS verification error" : "JWS verification error");
        }

        if (account is not null)
        {
            // The key signed a request that verified, whatever the Account's status: that is what
            // keeps an Account from being a Dormant Account. Nothing earlier counts, and nothing
            // unauthenticated ever does.
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await accounts.RecordSeenAsync(account, cancellationToken).ConfigureAwait(false);
        }

        if (account is not null && account.Status is not AccountStatus.Valid)
        {
            // Only after the signature verifies, so that a forged request gets the same answer for
            // a deactivated Account as for a live one; Boulder checks the status first (ADR 0071).
            return JwsReadResult.Refused(
                AcmeProblem.Unauthorized($"The Account is {account.Status.ToWireName()}."));
        }

        // The inner JWS carries no nonce: the request it travelled in has already spent one. One
        // that carries a nonce anyway is not refused for it, and the nonce is not consumed.
        if (!inner)
        {
            if (header.Nonce is null)
            {
                return Refuse(AcmeProblemTypes.BadNonce, StatusCodes.Status400BadRequest, "JWS has no anti-replay nonce");
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            if (!await nonces.ConsumeAsync(header.Nonce, cancellationToken).ConfigureAwait(false))
            {
                return Refuse(
                    AcmeProblemTypes.BadNonce,
                    StatusCodes.Status400BadRequest,
                    $"JWS has an invalid anti-replay nonce: \"{ProblemDetail.Echo(header.Nonce)}\"");
            }
        }

        if (header.Url is null)
        {
            return Malformed("The JWS protected header has no 'url'.");
        }

        if (!string.Equals(header.Url, expectedUrl, StringComparison.Ordinal))
        {
            // RFC 8555 §6.4 says the server MUST reject the request as unauthorized. The inner JWS
            // of a key rollover stays malformed: §7.3.5 names no type for it, and Boulder's
            // matchJWSURLs answers malformed.
            return inner
                ? Malformed($"The inner JWS 'url' ('{ProblemDetail.Echo(header.Url)}') does not match the outer JWS 'url' ('{expectedUrl}').")
                : JwsReadResult.Refused(AcmeProblem.Unauthorized(
                    $"JWS 'url' ('{ProblemDetail.Echo(header.Url)}') does not match the request URL ('{expectedUrl}')."));
        }

        string payload = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(envelope.Payload));

        return JwsReadResult.Verified(new VerifiedJws(key, account, payload));
    }

    private static TValue? Deserialize<TValue>(ReadOnlySpan<byte> json)
        where TValue : class
    {
        try
        {
            return JsonSerializer.Deserialize<TValue>(json, AcmeJson.Options);
        }
        catch (JsonException)
        // Stryker disable once Block: without the block the method returns its type's default, which is this null
        {
            return null;
        }
    }

    private static TValue? Deserialize<TValue>(string json)
        where TValue : class
        => Deserialize<TValue>(Encoding.UTF8.GetBytes(json));

    private static JwsReadResult Malformed(string detail) =>
        JwsReadResult.Refused(AcmeProblem.Malformed(detail));

    private static JwsReadResult Refuse(
        string type,
        int status,
        string detail,
        IReadOnlyList<string>? algorithms = null) =>
        JwsReadResult.Refused(new AcmeProblem
        {
            Type = type,
            Status = status,
            Detail = detail,
            Algorithms = algorithms,
        });
}
