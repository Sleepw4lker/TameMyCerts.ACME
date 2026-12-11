using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>
/// An Account's request for one certificate covering a set of Identifiers, issued from the
/// Certificate Template it names as its Profile or, when it names none, from the one its CSR
/// is matched to at finalization (ADR 0050).
/// </summary>
/// <remarks>
/// <para>
/// The Identifiers are the Identifiers of the Authorizations: one Authorization per Identifier,
/// possibly shared with another Order of the same Account when it was reused.
/// </para>
/// <para>
/// Only the states finalization drives are stored. Whether a pending Order is still pending, ready
/// or invalid is a fact about its Authorizations and the clock, so it is derived on every read
/// rather than kept in step by the Validation engine (ADR 0005: nothing is held in memory, and
/// nothing has to be pushed).
/// </para>
/// <para>
/// Finalization writes the submission intent — the CSR hash and the time — before anything
/// reaches the Certification Authority. Should the process die mid-submission, a processing Order
/// with an intent and no Issuance Record is the only evidence that a request may exist at the
/// Certification Authority with nobody to collect it (ADR 0019, ADR 0061).
/// </para>
/// </remarks>
public sealed class Order : IVersioned
{
    /// <summary>Retention derived from purpose: after a week a client has long since given up or succeeded.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(7);

    /// <summary>
    /// How long past its expiry an Order is kept before the retention sweep deletes it (ADR
    /// 0021). Expiry is the latest an Order reaches a terminal state; the reuse window after
    /// that is when nothing — no reused Authorization, no client reading it back — can refer to
    /// it any more.
    /// </summary>
    public static readonly TimeSpan RetentionAfterExpiry = Authorization.ValidLifetime;

    /// <summary>
    /// How long an invalid Order is kept after it went invalid (ADR 0021): long enough for a client
    /// to read the error and for the failures it caused to be counted over any window the rate
    /// limits use, short enough that abandoned Orders do not pile up. Nothing can finalize or
    /// reuse it any more.
    /// </summary>
    public static readonly TimeSpan RetentionAfterInvalid = TimeSpan.FromDays(1);

    /// <summary>More names than this on one certificate is a mistake, not a use case.</summary>
    public const int MaximumIdentifiers = 100;

    /// <summary>
    /// The longest <c>replaces</c> value the row holds, which is also the longest one that could
    /// ever name a certificate this ACME Server issued: the Issuance Record keeps an issuer key
    /// identifier of at most 64 bytes and a serial number of at most 20, which base64url and a
    /// separator make 114 characters. A longer value is refused rather than stored, since nothing
    /// it could name exists.
    /// </summary>
    public const int MaximumReplacesLength = 128;

    /// <summary>
    /// How long a submission may stay in flight before it is taken for lost. A round trip to the
    /// Certification Authority is seconds, and every target client has given up on the Order by
    /// then.
    /// </summary>
    public static readonly TimeSpan SubmissionTimeout = TimeSpan.FromMinutes(5);

    /// <summary>Room for a Certification Authority's disposition message, and no more.</summary>
    public const int MaximumErrorDetailLength = 1024;

    /// <summary>The opaque identifier in the Order's URL.</summary>
    public required string Id { get; init; }

    /// <summary>The Account that placed the Order.</summary>
    public required string AccountId { get; init; }

    /// <summary>
    /// The hash of the Identifier set the Order is for (<see cref="Identifier.SetHash"/>), kept so
    /// that an Account's unfinished Order for the same request can be found by an indexed lookup
    /// when it asks again (ADR 0077). The Identifiers of an Order never change, so neither does it.
    /// </summary>
    public required string IdentifierSetHash { get; init; }

    /// <summary>
    /// The <c>cn</c> of the Certificate Template the certificate is issued from: the Profile the
    /// Order named, or the template its CSR was matched to at finalization. Null until one or the
    /// other, and what the order object reports as <c>profile</c> from then on; null again when a
    /// submission that reached no Certification Authority is taken back from an Order that named no
    /// Profile (<see cref="AbandonSubmission"/>). The name as it was
    /// when chosen: the template is found by
    /// <see cref="CertificateTemplateOid"/> (ADR 0063).
    /// </summary>
    public string? CertificateTemplateName { get; set; }

    /// <summary>
    /// The <c>msPKI-Cert-Template-OID</c> of the Certificate Template the certificate is issued
    /// from, set together with <see cref="CertificateTemplateName"/>: what identifies the template
    /// at finalization (ADR 0063).
    /// </summary>
    public string? CertificateTemplateOid { get; set; }

    /// <summary>
    /// Whether the Order named a Profile when it was placed. <see cref="CertificateTemplateOid"/>
    /// cannot tell it once finalization has chosen a template for an Order that named none, and
    /// the Issuance Record keeps it for choosing a renewal's template (ADR 0062).
    /// </summary>
    public bool ProfileNamed { get; init; }

    /// <summary>
    /// The <c>cn</c> of the Certification Authority the submission went to, or is going to: chosen
    /// at finalization among those publishing the template (ADR 0061), and written with the intent
    /// to submit so that a submission the process dies in the middle of can still be found there.
    /// Null until then.
    /// </summary>
    public string? CertificationAuthorityName { get; set; }

    /// <summary>The stored state; read through <see cref="StatusAt"/>.</summary>
    public OrderStatus Status { get; set; } = OrderStatus.Pending;

    /// <summary>One Authorization per Identifier, some possibly reused from earlier Orders of the same Account.</summary>
    public List<Authorization> Authorizations { get; set; } = [];

    /// <summary>When the Order was placed.</summary>
    public required DateTime CreatedAtUtc { get; init; }

    /// <summary>
    /// When the Order expires: a pending Order is invalid from then, and the retention sweep counts
    /// from it. A client is shown <see cref="ExpiresAt"/>, which an Authorization can bring forward.
    /// </summary>
    public required DateTime ExpiresAtUtc { get; init; }

    /// <summary>The submission intent: the SHA-256 of the CSR, lowercase hex, written before the CA is called.</summary>
    public string? CsrHash { get; set; }

    /// <summary>When the submission intent was written. Null until finalization begins.</summary>
    public DateTime? SubmittedAtUtc { get; set; }

    /// <summary>The Issuance Record's identifier once a certificate was issued; the certificate URL names it.</summary>
    public string? CertificateId { get; set; }

    /// <summary>
    /// The Replacement Claim: the certificate identifier of the Predecessor Certificate, exactly as
    /// the client sent it in <c>replaces</c> (RFC 9773 §5). Null when the Order named none. Held
    /// here rather than on the Issuance Record because the claim lasts only as long as the Order
    /// does: an Order that becomes invalid releases the Predecessor Certificate for another
    /// attempt, which is what §5 means by a claim held by an Order "that is not invalid".
    /// </summary>
    public string? Replaces { get; set; }

    /// <summary>
    /// The Predecessor Certificate the Replacement Claim names, read from <see cref="Replaces"/>
    /// (<see cref="RenewalInformationCertificateId"/>), or null when the Order names none, or
    /// nothing that is a certificate identifier.
    /// </summary>
    public PredecessorCertificateId? PredecessorCertificate =>
        Replaces is not null
        && RenewalInformationCertificateId.TryParse(Replaces, out RenewalInformationCertificateId? predecessor)
            ? new PredecessorCertificateId(predecessor.IssuerKeyIdentifier, predecessor.SerialNumber)
            : null;

    /// <summary>
    /// When finalization failed the Order (<see cref="Fail"/>). Null unless it did. An Order that
    /// became invalid through its Authorizations has no such time: the sweep reads that from the
    /// Authorizations (ADR 0021).
    /// </summary>
    public DateTime? FailedAtUtc { get; set; }

    /// <summary>The problem type the Order failed with. Null unless it failed.</summary>
    public string? ErrorType { get; set; }

    /// <summary>The problem detail the Order failed with, cut to <see cref="MaximumErrorDetailLength"/>. Null unless it failed.</summary>
    public string? ErrorDetail { get; set; }

    /// <inheritdoc/>
    public Guid Version { get; set; } = Guid.NewGuid();

    /// <summary>The error the Order failed with, as one value. Null while it has not failed.</summary>
    public OrderError? Error => ErrorType is null ? null : new OrderError(ErrorType, ErrorDetail!);

    /// <summary>The Identifiers this Order is for, as a set: what the CSR and the certificate are checked against.</summary>
    public IReadOnlySet<Identifier> Identifiers => Authorizations.Select(authorization => authorization.Identifier).ToHashSet();

    /// <summary>The Authorizations in a stable order, which is the order the Identifiers are reported in.</summary>
    public IEnumerable<Authorization> AuthorizationsInOrder => Authorizations
        .OrderBy(authorization => authorization.IdentifierType)
        .ThenBy(authorization => authorization.IdentifierValue, StringComparer.Ordinal);

    /// <summary>
    /// The state a client sees now: a pending Order is ready once every Authorization is valid,
    /// and invalid once any Authorization can no longer become valid or the Order has expired.
    /// </summary>
    public OrderStatus StatusAt(DateTime now)
    {
        if (Status is not OrderStatus.Pending)
        {
            return Status;
        }

        if (now >= ExpiresAtUtc)
        {
            return OrderStatus.Invalid;
        }

        bool allValid = true;

        foreach (Authorization authorization in Authorizations)
        {
            switch (authorization.StatusAt(now))
            {
                case AuthorizationStatus.Valid:
                    break;
                case AuthorizationStatus.Pending:
                    allValid = false;
                    break;
                default:
                    return OrderStatus.Invalid;
            }
        }

        return allValid ? OrderStatus.Ready : OrderStatus.Pending;
    }

    /// <summary>
    /// When the Order is invalid from, as RFC 8555 §7.1.3 asks <c>expires</c> to say. Until
    /// finalization takes over, an expiring Authorization takes the Order with it (see
    /// <see cref="StatusAt"/>), so this is the earliest of its own expiry and that of every
    /// Authorization that still expires; after that it is its own. The stored
    /// <see cref="ExpiresAtUtc"/> is untouched, and retention keeps counting from it (ADR 0021).
    /// </summary>
    // Stryker disable once Linq: Min reads the times in any order, so prepending the Order's own expiry finds the same earliest one
    public DateTime ExpiresAt() =>
        Status is OrderStatus.Pending
            ? Authorizations
                .Where(authorization => authorization.Status is AuthorizationStatus.Pending or AuthorizationStatus.Valid)
                .Select(authorization => authorization.ExpiresAtUtc)
                .Append(ExpiresAtUtc)
                .Min()
            : ExpiresAtUtc;

    /// <summary>
    /// Records the intent to submit, and where to: the Order is processing from here until
    /// issuance succeeds or fails.
    /// </summary>
    public void BeginSubmission(string csrHash, string certificationAuthorityName, DateTime now)
    {
        Status = OrderStatus.Processing;
        CsrHash = csrHash;
        CertificationAuthorityName = certificationAuthorityName;
        SubmittedAtUtc = now;
    }

    /// <summary>
    /// Takes back the intent to submit, because the submission never reached any Certification
    /// Authority: the Order is as it was before finalization, ready for the same finalize to be sent
    /// again (ADR 0061). A template finalization chose for an Order that named no Profile goes too,
    /// since the next finalize chooses again; a named Profile stays.
    /// </summary>
    public void AbandonSubmission()
    {
        Status = OrderStatus.Pending;
        CsrHash = null;
        CertificationAuthorityName = null;
        SubmittedAtUtc = null;

        if (!ProfileNamed)
        {
            CertificateTemplateName = null;
            CertificateTemplateOid = null;
        }
    }

    /// <summary>Records issuance: the Order is valid, and its certificate URL names the Issuance Record.</summary>
    /// <param name="certificateId">The Issuance Record's identifier.</param>
    /// <exception cref="InvalidOperationException">
    /// The Order is not processing. Only a submission in flight can be issued: an Order the orphan
    /// sweep failed stays invalid, since RFC 8555 has no way back from it, and a certificate that
    /// arrives for it anyway is one nothing accounts for (ADR 0061).
    /// </exception>
    public void Issue(string certificateId)
    {
        if (Status is not OrderStatus.Processing)
        {
            throw new InvalidOperationException($"Order {Id} is {Status}, and only a processing Order can be issued.");
        }

        Status = OrderStatus.Valid;
        CertificateId = certificateId;
    }

    /// <summary>Fails the Order with the given error, cutting a long detail to <see cref="MaximumErrorDetailLength"/>.</summary>
    public void Fail(OrderError error, DateTime now)
    {
        Status = OrderStatus.Invalid;
        FailedAtUtc = now;
        ErrorType = error.Type;
        ErrorDetail = UntrustedText.Cut(error.Detail, MaximumErrorDetailLength);
    }
}
