using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Capacity;
using TameMyCerts.Acme.Server.Endpoints;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Accounts;

/// <summary>
/// Registers a key as an Account (RFC 8555 §7.3), for a newAccount whose JWS embeds the key and
/// whose payload has been read. A key that is already registered gets its Account back whether
/// or not the client asked for existing only; one that is not is created, or refused with
/// <c>accountDoesNotExist</c> when the client asked for existing only.
/// </summary>
/// <remarks>
/// The order of the answers is load-bearing. The lookup comes first, so that a registered key
/// keeps getting its Account back, since that reads and writes nothing, whatever else would
/// refuse a creation. Of the refusals of a creation, the database size limit comes after the
/// Terms of Service (ADR 0021), and the newAccount limit last of all: it counts Accounts created
/// per address (ADR 0049), so the permit is taken only by a request that is about to create one.
/// A look-up of an existing Account, an onlyReturnExisting miss and every refusal before it spend
/// nothing.
/// </remarks>
public sealed partial class AccountRegistration(
    AccountStore accounts,
    DatabaseCapacityMonitor capacity,
    NewAccountRateLimiter limiter,
    AcmeUrls urls,
    IAuditSink audit,
    CorrelationContext correlation,
    ILoggerFactory loggerFactory)
{
    /// <summary>
    /// Returns the Account the key is, creating it when the request asks for that and may.
    /// </summary>
    /// <param name="key">The key the newAccount's JWS embeds, its signature verified.</param>
    /// <param name="request">The newAccount payload, as read.</param>
    /// <param name="origin">Where the request came from, which the Audit Event of a creation names.</param>
    /// <param name="address">The partition key of the client address, which the newAccount limit is counted against.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    public async Task<AccountRegistrationResult> RegisterAsync(
        AccountKey key,
        NewAccountRequest request,
        RequestOrigin origin,
        string address,
        CancellationToken cancellationToken)
    {
        Account? existing = await accounts.FindByThumbprintAsync(key.Thumbprint, cancellationToken);

        if (existing is not null)
        {
            return Existing(existing);
        }

        if (request.OnlyReturnExisting is true)
        {
            return AccountRegistrationResult.Refused(new AcmeProblem
            {
                Type = AcmeProblemTypes.AccountDoesNotExist,
                Status = StatusCodes.Status400BadRequest,
                Detail = "No Account is registered for this key. Register without onlyReturnExisting to create one.",
            });
        }

        // RFC 8555 §7.3: a server that names Terms of Service MUST reject a newAccount that does
        // not agree to them. Only creation is refused: a registered key got its Account back
        // above, whatever this request said, and an existing-only lookup is a question, not a
        // registration. What the client sent is still recorded on the Account as given.
        if (urls.TermsOfService is not null && request.TermsOfServiceAgreed is not true)
        {
            return AccountRegistrationResult.Refused(AcmeProblem.TermsOfServiceNotAgreed(urls.TermsOfService));
        }

        // Only creation is refused at the limit (ADR 0021): a registered key got its Account
        // back above, and keeps getting it, since that reads and writes nothing.
        if (capacity.IsFull)
        {
            return AccountRegistrationResult.Refused(AcmeProblem.DatabaseFull("creating an Account"));
        }

        // The limit counts Accounts created per address (ADR 0049), so the permit is taken only by
        // a request that is about to create one: a look-up of an existing Account, an
        // onlyReturnExisting miss and every refusal above spend nothing. The request consumed its
        // nonce, so the refusal carries a fresh one like any other error of a POST.
        if (await limiter.RefusalAsync(address, cancellationToken) is { } refusal)
        {
            return AccountRegistrationResult.Refused(refusal);
        }

        AccountCreation creation = await accounts.CreateAsync(
            key,
            request.TermsOfServiceAgreed is true,
            cancellationToken);

        // Another request registered the key after this one looked and before it inserted. The
        // Account is that request's: this one is answered as if it had found it above, and the
        // creation is the winner's to audit and log. The permit stays spent.
        if (!creation.Created)
        {
            return Existing(creation.Account);
        }

        Account created = creation.Account;

        // Written before the response it describes (ADR 0009): the address is the only record of
        // who asked beyond the key, and the user agent names the client.
        audit.Write(AuditEvents.AccountCreatedEvent(
            AuditEnvelope.ForAccount(correlation.Current, created.Thumbprint, created.Id),
            origin.SourceAddress,
            origin.UserAgent,
            origin.ProxyAddress));

        // The category is the one this line has always been written under, before registration
        // had a class of its own, so that a log filter set for it keeps matching.
        ILogger logger = loggerFactory.CreateLogger(typeof(AcmeEndpoints));
        Log.AccountCreated(logger, created.Id);

        return AccountRegistrationResult.Created(created);
    }

    /// <summary>
    /// RFC 8555 §7.3: the answer to a newAccount for a key that is already registered. A
    /// deactivated Account's URL is of no use to the client, so it is told the Account is gone
    /// rather than handed the URL, as Boulder tells it, with the status this ACME Server already
    /// answers a deactivated Account's own requests with. Otherwise the Account is returned as it
    /// is, whatever the request carried.
    /// </summary>
    private static AccountRegistrationResult Existing(Account existing)
    {
        if (existing.Status is not AccountStatus.Valid)
        {
            return AccountRegistrationResult.Refused(AcmeProblem.Unauthorized(
                $"An Account exists for this key but is {existing.Status.ToWireName()}. Register with another key."));
        }

        return AccountRegistrationResult.Found(existing);
    }

    private static partial class Log
    {
        [LoggerMessage(Level = LogLevel.Information, Message = "Account {AccountId} was created.")]
        public static partial void AccountCreated(ILogger logger, string accountId);
    }
}
