using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// What became of an Order's submission, once it is decided: by <see cref="OrderFinalization"/>
/// from what the Certification Authorities answered, or by <see cref="OrphanedSubmissionWorkUnit"/>
/// for a submission nothing completed. <see cref="FinalizationOutcomeRecorder"/> records each one:
/// the Diagnostic Log line, the save, the Audit Event and the Admin signal.
/// </summary>
/// <remarks>
/// Closed: every outcome is one of the records nested here, and each one names the method of the
/// recorder that records it, so an outcome added here does not compile until it is recorded. C#
/// checks no <c>switch</c> over a class hierarchy for exhaustiveness.
/// </remarks>
public abstract record FinalizationOutcome
{
    private FinalizationOutcome()
    {
    }

    /// <summary>Records this outcome with the recorder's method for it.</summary>
    internal abstract Task<OrderFinalizationResult> RecordWithAsync(FinalizationOutcomeRecorder recorder, CancellationToken cancellationToken);

    /// <summary>
    /// No Certification Authority was reached at all: the Order is made ready again, and the client
    /// is told to send the same finalize again (ADR 0061).
    /// </summary>
    /// <param name="Order">The Order whose submission is abandoned.</param>
    /// <param name="Busy">The Certification Authorities that had every call allowed in flight busy.</param>
    public sealed record Unreached(Order Order, IReadOnlyList<string> Busy) : FinalizationOutcome
    {
        internal override Task<OrderFinalizationResult> RecordWithAsync(FinalizationOutcomeRecorder recorder, CancellationToken cancellationToken) =>
            recorder.RecordUnreachedAsync(this, cancellationToken);
    }

    /// <summary>
    /// No Certification Authority took the request: every one refused the Enrollment Identity, which
    /// is a denial (ADR 0039), or one failed in a way that may have been its own (ADR 0061).
    /// </summary>
    /// <param name="Order">The Order, which fails.</param>
    /// <param name="Account">The Account that asked.</param>
    /// <param name="Request">The CSR that was to be submitted.</param>
    /// <param name="Identifiers">The Order's Identifiers.</param>
    /// <param name="Failures">The Certification Authorities that failed, each with its failure.</param>
    /// <param name="Refusals">The Certification Authorities that refused the Enrollment Identity, each with its reason.</param>
    /// <param name="RefusalCode">The HRESULT of the last refusal, or 0 when there was none.</param>
    public sealed record Unsubmitted(
        Order Order,
        Account Account,
        CertificateSigningRequest Request,
        IReadOnlySet<Identifier> Identifiers,
        IReadOnlyList<string> Failures,
        IReadOnlyList<string> Refusals,
        int RefusalCode) : FinalizationOutcome
    {
        internal override Task<OrderFinalizationResult> RecordWithAsync(FinalizationOutcomeRecorder recorder, CancellationToken cancellationToken) =>
            recorder.RecordUnsubmittedAsync(this, cancellationToken);
    }

    /// <summary>The Certification Authority denied the request.</summary>
    /// <param name="Order">The Order, which fails.</param>
    /// <param name="Account">The Account that asked.</param>
    /// <param name="Request">The CSR that was submitted.</param>
    /// <param name="Identifiers">The Order's Identifiers.</param>
    /// <param name="Template">The Certificate Template the request was for.</param>
    /// <param name="Result">What the Certification Authority answered.</param>
    public sealed record Denied(
        Order Order,
        Account Account,
        CertificateSigningRequest Request,
        IReadOnlySet<Identifier> Identifiers,
        CertificateTemplate Template,
        CertificateSubmissionResult Result) : FinalizationOutcome
    {
        internal override Task<OrderFinalizationResult> RecordWithAsync(FinalizationOutcomeRecorder recorder, CancellationToken cancellationToken) =>
            recorder.RecordDeniedAsync(this, cancellationToken);
    }

    /// <summary>The Certification Authority held the request as a Pending Request, which a Servable template should never produce.</summary>
    /// <param name="Order">The Order, which fails.</param>
    /// <param name="Account">The Account that asked.</param>
    /// <param name="Request">The CSR that was submitted.</param>
    /// <param name="Identifiers">The Order's Identifiers.</param>
    /// <param name="Template">The Certificate Template the request was for.</param>
    /// <param name="Result">What the Certification Authority answered.</param>
    public sealed record HeldPending(
        Order Order,
        Account Account,
        CertificateSigningRequest Request,
        IReadOnlySet<Identifier> Identifiers,
        CertificateTemplate Template,
        CertificateSubmissionResult Result) : FinalizationOutcome
    {
        internal override Task<OrderFinalizationResult> RecordWithAsync(FinalizationOutcomeRecorder recorder, CancellationToken cancellationToken) =>
            recorder.RecordHeldPendingAsync(this, cancellationToken);
    }

    /// <summary>The Certification Authority failed the request.</summary>
    /// <param name="Order">The Order, which fails.</param>
    /// <param name="Template">The Certificate Template the request was for.</param>
    /// <param name="Result">What the Certification Authority answered.</param>
    public sealed record Failed(Order Order, CertificateTemplate Template, CertificateSubmissionResult Result) : FinalizationOutcome
    {
        internal override Task<OrderFinalizationResult> RecordWithAsync(FinalizationOutcomeRecorder recorder, CancellationToken cancellationToken) =>
            recorder.RecordFailedAsync(this, cancellationToken);
    }

    /// <summary>The Certification Authority issued, and the certificate it returned could not be read.</summary>
    /// <param name="Order">The Order, which fails.</param>
    /// <param name="Template">The Certificate Template the request was for.</param>
    /// <param name="Result">What the Certification Authority answered.</param>
    /// <param name="ConfigurationString">The configuration string of the Certification Authority that answered.</param>
    /// <param name="Exception">Why the certificate could not be read.</param>
    public sealed record Unreadable(
        Order Order,
        CertificateTemplate Template,
        CertificateSubmissionResult Result,
        string ConfigurationString,
        Exception Exception) : FinalizationOutcome
    {
        internal override Task<OrderFinalizationResult> RecordWithAsync(FinalizationOutcomeRecorder recorder, CancellationToken cancellationToken) =>
            recorder.RecordUnreadableAsync(this, cancellationToken);
    }

    /// <summary>The Certification Authority issued a certificate that does not match the Order (ADR 0014): it is revoked.</summary>
    /// <param name="Order">The Order, which fails.</param>
    /// <param name="Account">The Account that asked.</param>
    /// <param name="Request">The CSR that was submitted.</param>
    /// <param name="Identifiers">The Order's Identifiers.</param>
    /// <param name="ConfigurationString">The configuration string of the Certification Authority that issued.</param>
    /// <param name="Result">What the Certification Authority answered.</param>
    /// <param name="Certificate">The certificate it issued, which the caller disposes of once the outcome is recorded.</param>
    /// <param name="Difference">What does not match.</param>
    public sealed record Mismatch(
        Order Order,
        Account Account,
        CertificateSigningRequest Request,
        IReadOnlySet<Identifier> Identifiers,
        string ConfigurationString,
        CertificateSubmissionResult Result,
        IssuedCertificate Certificate,
        string Difference) : FinalizationOutcome
    {
        internal override Task<OrderFinalizationResult> RecordWithAsync(FinalizationOutcomeRecorder recorder, CancellationToken cancellationToken) =>
            recorder.RecordMismatchAsync(this, cancellationToken);
    }

    /// <summary>
    /// The Certification Authority issued a certificate that matches the Order, and the Issuance
    /// Record was committed, lost to another writer or not recorded: <paramref name="Commit"/> says which.
    /// </summary>
    /// <param name="Order">The Order.</param>
    /// <param name="Account">The Account that asked.</param>
    /// <param name="Request">The CSR that was submitted.</param>
    /// <param name="Identifiers">The Order's Identifiers.</param>
    /// <param name="Template">The Certificate Template the request was for.</param>
    /// <param name="ConfigurationString">The configuration string of the Certification Authority that issued.</param>
    /// <param name="Result">What the Certification Authority answered.</param>
    /// <param name="Certificate">The certificate it issued, which the caller disposes of once the outcome is recorded.</param>
    /// <param name="Record">The Issuance Record that was to be committed.</param>
    /// <param name="Commit">What <see cref="OrderStore.TryRecordIssuanceAsync"/> made of it.</param>
    /// <param name="Validation">How each name was validated, for Audit Event 2000.</param>
    /// <param name="Origin">Where the finalize request came from.</param>
    public sealed record Issued(
        Order Order,
        Account Account,
        CertificateSigningRequest Request,
        IReadOnlySet<Identifier> Identifiers,
        CertificateTemplate Template,
        string ConfigurationString,
        CertificateSubmissionResult Result,
        IssuedCertificate Certificate,
        IssuanceRecord Record,
        IssuanceRecordCommit Commit,
        string Validation,
        RequestOrigin Origin) : FinalizationOutcome
    {
        internal override Task<OrderFinalizationResult> RecordWithAsync(FinalizationOutcomeRecorder recorder, CancellationToken cancellationToken) =>
            recorder.RecordIssuedAsync(this, cancellationToken);
    }

    /// <summary>
    /// A submission whose outcome was never recorded: a process died between writing the intent and
    /// recording the outcome, and the orphan sweep found the Order still processing, or the
    /// submission failed after the request was handed to the Certification Authority, in a way that
    /// does not show whether it arrived (ADR 0061).
    /// </summary>
    /// <param name="Order">The Order, which fails.</param>
    /// <param name="FoundAtUtc">When the sweep or the failed submission found it, which is when it fails.</param>
    public sealed record Orphaned(Order Order, DateTime FoundAtUtc) : FinalizationOutcome
    {
        internal override Task<OrderFinalizationResult> RecordWithAsync(FinalizationOutcomeRecorder recorder, CancellationToken cancellationToken) =>
            recorder.RecordOrphanedAsync(this, cancellationToken);
    }
}
