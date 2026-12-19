using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// What an Order's submission tells the Certification Authority about the client, and how the
/// issuance Audit Event describes its validation: both from one read of the valid Challenges, so
/// that they agree. Part of <see cref="OrderFinalization"/>.
/// </summary>
public sealed class SubmissionDescription(
    ChallengeStore challenges,
    AcmeUrls urls,
    IOptionsMonitor<IssuanceOptions> issuanceOptions,
    CorrelationContext correlation)
{
    /// <summary>
    /// The request attributes of this Order's submission, and the Validation description for Audit
    /// Event 2000. Settled before the intent is written: the one database read it needs failing
    /// must leave nothing behind (ADR 0087).
    /// </summary>
    /// <param name="order">The Order, with its Authorizations.</param>
    /// <param name="account">The Account that asked.</param>
    /// <param name="origin">Where the finalize request came from.</param>
    /// <param name="cancellationToken">Cancels the read of the valid Challenges.</param>
    public async Task<DescribedSubmission> DescribeAsync(
        Order order,
        Account account,
        RequestOrigin origin,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyDictionary<string, string> validated = await ValidatedTypesAsync(order, cancellationToken).ConfigureAwait(false);
        string validation = SubmissionAttributes.DescribeValidation(order, validated);
        IReadOnlyList<RequestAttributeEntry> attributes = AttributesOf(order, account, origin, SubmissionAttributes.DescribeTypes(order, validated));

        return new DescribedSubmission(attributes, validation);
    }

    /// <summary>
    /// The type of the valid Challenge of each of the Order's Authorizations. Audit Event 2000's
    /// <c>Validation</c> field is built from it per name and the <c>TmcAcmeValidations</c> request
    /// attribute as the distinct types, so that the two agree.
    /// </summary>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    private async Task<IReadOnlyDictionary<string, string>> ValidatedTypesAsync(Order order, CancellationToken cancellationToken) =>
        await challenges
            .ValidatedTypesAsync([.. order.Authorizations.Select(authorization => authorization.Id)], cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// The <c>TmcAcme*</c> request attributes of this Order's submission: a record at the
    /// Certification Authority of who asked and how the names were proved, never a basis for a
    /// decision (ADR 0087).
    /// </summary>
    private IReadOnlyList<RequestAttributeEntry> AttributesOf(
        Order order,
        Account account,
        RequestOrigin origin,
        string validationTypes) =>
        // The claim was checked against the Issuance Records when the Order was placed, so the
        // serial number is read from it rather than looked up again.
        SubmissionAttributes.Build(
            issuanceOptions.CurrentValue.RecordClientInRequest,
            origin.SourceAddress,
            origin.UserAgent,
            urls.Account(account.Id),
            urls.Order(order.Id),
            correlation.Current,
            validationTypes,
            order.PredecessorCertificate?.SerialNumber,
            ServiceLifecycleAuditor.Version);
}
