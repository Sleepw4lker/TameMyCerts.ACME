using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>
/// How <see cref="OrderStore.TryRecordIssuanceAsync"/> ended: what the caller does about the
/// certificate depends on it, while the request's context already holds what the database holds.
/// </summary>
public abstract record IssuanceRecordCommit
{
    private IssuanceRecordCommit()
    {
    }

    /// <summary>
    /// The Issuance Record is stored, with the Order going valid and the Predecessor Certificate's
    /// mark, whether the save said so or only the database could.
    /// </summary>
    /// <param name="Predecessor">
    /// The Issuance Record of the Predecessor Certificate the Order replaced, or null when it named
    /// none, or what it named is no longer on record.
    /// </param>
    public sealed record Recorded(IssuanceRecord? Predecessor) : IssuanceRecordCommit;

    /// <summary>
    /// Another writer settled the Order first, normally the orphan sweep failing it as lost: nothing
    /// was stored, and the Order is reloaded to what that writer made it.
    /// </summary>
    public sealed record LostToAnotherWriter : IssuanceRecordCommit;

    /// <summary>
    /// The save failed and the Issuance Record is not stored, or could not be found stored: what
    /// it left pending is discarded, so that failing the Order can still be saved.
    /// </summary>
    /// <param name="Exception">What the save threw.</param>
    public sealed record NotRecorded(Exception Exception) : IssuanceRecordCommit;
}
