using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Renewal;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// The ACME Server's own durable record that it submitted a given certificate: what links the
/// certificate to the Account that ordered it, the Template Revision in force at the time, and the
/// coordinates needed to retrieve it from the Certification Authority again (ADR 0022).
/// </summary>
/// <remarks>
/// Attribution comes from here, not from ADCS, whose database shows the Enrollment Identity as
/// requester of everything (ADR 0001). Revocation is refused for certificates with no Issuance
/// Record (ADR 0004), and renewal information reads the Template Revision from it (ADR 0012).
/// </remarks>
public sealed class IssuanceRecord
{
    /// <summary>
    /// How long past the certificate's expiry the record is kept before the retention sweep
    /// deletes it (ADR 0021). Revocation (ADR 0004) and renewal information (ADR 0012) both stop
    /// mattering when the certificate expires; the grace period covers clocks that disagree and
    /// a client asking about a certificate it has only just replaced.
    /// </summary>
    public static readonly TimeSpan RetentionAfterExpiry = TimeSpan.FromDays(30);

    /// <summary>
    /// How long past the certificate's expiry an Order of the same Account for exactly its
    /// Identifier set still counts as its renewal and can earn the Renewal Exemption (ADR 0049):
    /// as long as the record is kept, so that the answer never depends on whether the retention
    /// sweep has run yet. A client whose host was off when the certificate ran out is renewing it,
    /// not ordering something new.
    /// </summary>
    public static readonly TimeSpan RenewableAfterExpiry = RetentionAfterExpiry;

    /// <summary>The longest serial number a certificate may carry, in octets (RFC 5280 §4.1.2.2).</summary>
    public const int MaximumSerialNumberOctets = 20;

    /// <summary>
    /// The longest issuer key identifier recorded, in octets. RFC 5280 sets no limit; 64 octets is
    /// far above any real key identifier, which is typically a 20-octet SHA-1 hash.
    /// </summary>
    public const int MaximumKeyIdentifierOctets = 64;

    /// <summary>
    /// The longest <see cref="KeyAlgorithmOid"/> recorded. A certificate is issued only for a key a
    /// template accepts, so the value is one of the algorithms <see cref="KeyShape"/> recognises,
    /// the longest of which, an ECDSA key with its curve, is 46 characters.
    /// </summary>
    public const int MaximumKeyAlgorithmOidLength = 64;

    /// <summary>The opaque identifier in the certificate's URL. Outlives the Order, so it is not the Order's.</summary>
    public required string Id { get; init; }

    /// <summary>The Order the certificate was issued for, which the Audit Events about the certificate name.</summary>
    public required string OrderId { get; init; }

    /// <summary>The Account that ordered the certificate: the attribution the CA database cannot give.</summary>
    public required string AccountId { get; init; }

    /// <summary>
    /// The Identifiers the certificate was issued for, as <see cref="Identifier.Join"/> writes them.
    /// Recorded here because the Order that names them is swept a fortnight after it is placed,
    /// while an Order replacing this certificate arrives months later and has to be checked against
    /// them (RFC 9773 §5).
    /// </summary>
    public required string Identifiers { get; init; }

    /// <summary>
    /// <see cref="Identifier.SetHash"/> of the Identifiers: what the duplicate certificate limit
    /// counts the records of one Identifier set by, across Accounts (ADR 0076). A column of its own
    /// because <see cref="Identifiers"/> is unbounded text that cannot be indexed.
    /// </summary>
    public required string IdentifierSetHash { get; init; }

    /// <summary>The <c>cn</c> of the Certification Authority that issued the certificate.</summary>
    public required string CertificationAuthorityName { get; init; }

    /// <summary>
    /// The <c>cn</c> of the Certificate Template the certificate was issued from, as it was at
    /// issuance and as the submission named it. Kept for whoever reads the record; never updated
    /// afterwards, and never what the template is looked up by.
    /// </summary>
    public required string CertificateTemplateName { get; init; }

    /// <summary>
    /// The <c>msPKI-Cert-Template-OID</c> of the Certificate Template the certificate was issued
    /// from: what its live Template Revision and its Superseded Template standing are looked up by
    /// (ADR 0063).
    /// </summary>
    public required string CertificateTemplateOid { get; init; }

    /// <summary>The Certificate Template's major version at issuance.</summary>
    public required int TemplateRevision { get; init; }

    /// <summary>
    /// The algorithm of the key the CSR was for, as <see cref="KeyShape.AlgorithmOid"/> spells it:
    /// with <see cref="RsaKeySize"/>, the key a renewal of the same request is chosen a template
    /// for (ADR 0062). Recorded as the request stated it, never derived from the template.
    /// </summary>
    public required string KeyAlgorithmOid { get; init; }

    /// <summary>The modulus size in bits of an RSA key the CSR was for, and zero for every other kind.</summary>
    public required int RsaKeySize { get; init; }

    /// <summary>
    /// The extended key usages the CSR asked for, as <see cref="JoinExtendedKeyUsages"/> writes
    /// them, and empty when it asked for none: an empty set stays empty, so that choosing a
    /// template for a renewal applies the Server Authentication default itself (ADR 0062).
    /// </summary>
    public required string RequestedExtendedKeyUsages { get; init; }

    /// <summary>Whether the Order named a Profile, in which case that template is the only candidate for a renewal too (ADR 0062).</summary>
    public required bool ProfileNamed { get; init; }

    /// <summary>
    /// The Certificate Template's overlap period, its Renewal Period, at issuance: what
    /// <see cref="RenewalWindowOpensAtUtc"/> was worked out from, kept for whoever reads the record.
    /// </summary>
    public required TimeSpan TemplateOverlapPeriod { get; init; }

    /// <summary>
    /// Where the Renewal Window of the certificate opens while it is current, as
    /// <see cref="Renewal.RenewalWindow.ScheduledStart"/> worked it out at issuance from
    /// <see cref="TemplateOverlapPeriod"/> and the certificate's real lifetime. Stored rather than
    /// derived from the live template, so that a later change to the Renewal Period reaches only
    /// the certificates issued after it, as the PKI administrator set it for them (ADR 0012).
    /// Staleness, revocation and replacement override it.
    /// </summary>
    public required DateTime RenewalWindowOpensAtUtc { get; init; }

    /// <summary>
    /// The Certification Authority as ADCS addressed it at issuance. Request identifiers are unique
    /// per CA only. Kept as it was written, never rewritten: a revocation or a download goes to
    /// <see cref="CurrentConfigurationString"/>, which follows a Certification Authority moved to
    /// another host (ADR 0022).
    /// </summary>
    public required string ConfigurationString { get; init; }

    /// <summary>The Certification Authority's request identifier: with <see cref="ConfigurationString"/>, what retrieves the certificate from the CA again.</summary>
    public required int RequestId { get; init; }

    /// <summary>Uppercase hex, as the platform prints it.</summary>
    public required string SerialNumber { get; init; }

    /// <summary>Uppercase hex. Null when the certificate carries no authority key identifier.</summary>
    public string? IssuerKeyIdentifier { get; init; }

    /// <summary>
    /// The SHA-256 of the certificate as issued, uppercase hex: what a certificate presented for
    /// revocation is matched against, so that only the very certificate this ACME Server issued
    /// is found, never one that merely names the same serial number.
    /// </summary>
    public required string CertificateThumbprint { get; init; }

    /// <summary>The SHA-256 of the CSR, lowercase hex, matching the submission intent on the Order.</summary>
    public required string CsrHash { get; init; }

    /// <summary>When the certificate was issued; the chain cache's lifetime counts from here.</summary>
    public required DateTime IssuedAtUtc { get; init; }

    /// <summary>When the certificate expires: the Renewal Window is placed against it, and the record is deleted <see cref="RetentionAfterExpiry"/> after it.</summary>
    public required DateTime NotAfterUtc { get; init; }

    /// <summary>When the certificate was revoked through this ACME Server. Null while it has not been.</summary>
    public DateTime? RevokedAtUtc { get; private set; }

    /// <summary>The reason given at revocation. Null while the certificate has not been revoked.</summary>
    public RevocationReason? RevocationReason { get; private set; }

    /// <summary>Whether the certificate was revoked through this ACME Server.</summary>
    public bool IsRevoked => RevokedAtUtc is not null;

    /// <summary>
    /// When the certificate was replaced: the moment an Order holding a Replacement Claim on it was
    /// issued. Null while it has not been. Durable here rather than derived from the Orders that
    /// claimed it, because an Order is swept a fortnight after it is placed while this record lives
    /// as long as the certificate does — so a claim read from live Orders alone would lapse and let
    /// the same certificate be replaced again every fortnight of its life.
    /// </summary>
    public DateTime? ReplacedAtUtc { get; private set; }

    /// <summary>Whether a later certificate has replaced this one.</summary>
    public bool IsReplaced => ReplacedAtUtc is not null;

    /// <summary>
    /// When an Order replacing this certificate was granted the Renewal Exemption: the moment it
    /// was placed. Null while none has been. Written once, in the same save as that Order, and
    /// never cleared, so that one certificate earns one exemption however its Replacement Claims
    /// end. A claim is released when its Order becomes invalid, which the Account can bring about
    /// itself at any time by deactivating an Authorization; an exemption that came back with the
    /// claim could be spent again straight away, and without limit.
    /// </summary>
    public DateTime? RenewalExemptionGrantedAtUtc { get; private set; }

    /// <summary>Whether an Order replacing this certificate has already been granted the Renewal Exemption.</summary>
    public bool IsRenewalExemptionGranted => RenewalExemptionGrantedAtUtc is not null;

    /// <summary>
    /// When a renewal information query first found this certificate stale: the point the Renewal
    /// Window opens at from then on. Null until then. Anchored here, in the database, so that every
    /// later query on every node answers the same six hours; a window that opened at each query
    /// would never let a client's random point in it fall into the past, and the client would never
    /// renew.
    /// </summary>
    public DateTime? RenewalAdvisedAtUtc { get; private set; }

    /// <summary>
    /// How far the Admin Events about this certificate not being renewed have gone (ADR 0009):
    /// <see cref="RenewalNotice.None"/> until it is overdue, and never back once it is
    /// <see cref="RenewalNotice.Expired"/> or <see cref="RenewalNotice.Resolved"/>. Only the daily
    /// evaluation moves it, conditionally on the row, so that of two nodes one writes each event.
    /// </summary>
    public RenewalNotice RenewalNotice { get; private set; } = RenewalNotice.None;

    /// <summary>
    /// The correlation identifier of the evaluation that last moved <see cref="RenewalNotice"/>,
    /// which its Admin Event carries; null before the first move and after a move taken back. It
    /// is how an evaluation that moves many records in one statement learns which of them it moved
    /// itself, and so which events are its to write, when another node moved some meanwhile.
    /// </summary>
    public string? RenewalNoticeMovedBy { get; private set; }

    /// <summary>
    /// Whether the certificate should be replaced now, on one of ADCS's two signals: the
    /// Certificate Template's Template Revision has moved above the one this certificate was issued
    /// from (ADR 0012), or the template is a Superseded Template and a renewal of the same request
    /// would be issued from a Servable template that names it (ADR 0062). Either way only
    /// towards a renewal that would be issued: a revision increment after which the same request is
    /// refused, as one for a key the template no longer accepts is, advises nothing (ADR 0012). A
    /// template in no live view, or one at a lower revision, is not stale on the first.
    /// </summary>
    public bool IsStale(TemplateStanding standing) =>
        standing.MovesToSuccessor
        || (standing.RenewalSelected && standing.Live is not null && standing.Live.MajorRevision > TemplateRevision);

    /// <summary>
    /// The extended key usages as <see cref="RequestedExtendedKeyUsages"/> keeps them: their OIDs in
    /// ordinal order, separated by single spaces.
    /// </summary>
    public static string JoinExtendedKeyUsages(IEnumerable<string> extendedKeyUsages) =>
        string.Join(' ', extendedKeyUsages.Order(StringComparer.Ordinal));

    /// <summary>
    /// Where the Certification Authority that issued the certificate is to be asked now, given the
    /// configuration strings ADCS currently lists under its <see cref="CertificationAuthorityName"/>
    /// (ADR 0022). A Certification Authority moved to a new host keeps its name, its key and its
    /// database, so the certificate is there, at the new address.
    /// </summary>
    /// <param name="current">The configuration strings ADCS lists for that name now.</param>
    /// <returns>
    /// <see cref="ConfigurationString"/> when ADCS lists none, since the stored address is then the
    /// only one there is, and when it is among those listed, since nothing has moved. Otherwise the
    /// one listed, or of several, the first in ordinal order ignoring case: a choice that does not
    /// depend on the order the directory happened to return them in.
    /// </returns>
    public string CurrentConfigurationString(IReadOnlyCollection<string> current)
    {
        if (current.Count is 0 || current.Contains(ConfigurationString, StringComparer.OrdinalIgnoreCase))
        {
            return ConfigurationString;
        }

        // Stryker disable once Linq: current is not empty here, so First and FirstOrDefault take the same string
        return current.Order(StringComparer.OrdinalIgnoreCase).First();
    }

    /// <summary>The kind of key the certificate was requested for, rebuilt from what the record keeps.</summary>
    public KeyShape RequestedKey() => KeyShape.Recorded(KeyAlgorithmOid, RsaKeySize);

    /// <summary>The extended key usages the CSR asked for, as a set; empty when it asked for none.</summary>
    public IReadOnlySet<string> RequestedExtendedKeyUsageSet() =>
        new HashSet<string>(RequestedExtendedKeyUsages.Split(' ', StringSplitOptions.RemoveEmptyEntries), StringComparer.Ordinal);

    /// <summary>
    /// Whether the certificate covers at least one of these Identifiers, which is what RFC 9773 §5
    /// asks of an Order and the Predecessor Certificate it claims to replace.
    /// </summary>
    public bool SharesIdentifierWith(IEnumerable<Identifier> identifiers) =>
        Identifier.ShareAny(Identifiers, identifiers);

    /// <summary>Records the moment renewal was first advised. Returns false when it already was.</summary>
    public bool AdviseRenewal(DateTime now)
    {
        if (RenewalAdvisedAtUtc is not null)
        {
            return false;
        }

        RenewalAdvisedAtUtc = now;
        return true;
    }

    /// <summary>
    /// Records that a certificate replacing this one has been issued. Returns false when one
    /// already had been, so that two Orders which both won a Replacement Claim in a race still
    /// leave one answer behind, and the first one wins.
    /// </summary>
    public bool MarkReplaced(DateTime now)
    {
        if (ReplacedAtUtc is not null)
        {
            return false;
        }

        ReplacedAtUtc = now;
        return true;
    }

    /// <summary>
    /// Records that an Order replacing this certificate was granted the Renewal Exemption. The
    /// store writes it conditionally on the row, so that of two Orders racing for it only one is
    /// granted it; this keeps the loaded record in step with what was written.
    /// </summary>
    public void GrantRenewalExemption(DateTime now) => RenewalExemptionGrantedAtUtc = now;

    /// <summary>
    /// Records that the Certification Authority has revoked the certificate. Recorded after the
    /// CA has done it, never before: a record claiming a revocation the CA has not made would
    /// refuse the retry that could still make it.
    /// </summary>
    public void Revoke(RevocationReason reason, DateTime now)
    {
        RevokedAtUtc = now;
        RevocationReason = reason;
    }
}
