using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Renewal;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Server.Renewal;

/// <summary>
/// Answers a renewal information query (RFC 9773): finds the Issuance Record the certificate
/// identifier names and derives its Renewal Window from where its Certificate Template stands now
/// (ADR 0012, ADR 0062).
/// </summary>
/// <remarks>
/// <para>
/// The certificate is stale when the template's Template Revision has moved on and a renewal of the
/// same request, its key, the extended key usages it asked for and whether it named a Profile,
/// would be issued (ADR 0012), or when a Servable template names it in its Superseded Templates
/// list and that renewal would be issued from a Servable template that names it (ADR 0062). A
/// renewal that would be refused leaves the normal schedule standing, and so does one that would
/// land on the same template again, or on a third template that does not name it, through
/// supersession. A template that merely stopped being
/// Servable is neither: an outage and a retirement look the same from here. A template in no
/// Certification Authority's view — gone from the directory, or discovery serving an empty view
/// (ADR 0055) — leaves the schedule the Issuance Record captured at issuance in force.
/// </para>
/// <para>
/// The first query to find a certificate stale writes that moment to its Issuance Record, so
/// that the six-hour window then stands still across queries and nodes. A certificate without an
/// authority key identifier cannot be named by RFC 9773 at all and is unknown here.
/// </para>
/// </remarks>
public sealed class RenewalInformation(
    IssuanceRecordStore records,
    ProfileCatalog profiles,
    TimeProvider clock)
{
    /// <summary>The Renewal Window of the certificate the identifier names, or null when this ACME Server did not issue it.</summary>
    public async Task<RenewalWindow?> AdviseAsync(RenewalInformationCertificateId id, CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IssuanceRecord? record = await records
            .FindByIssuerKeyIdentifierAndSerialNumberAsync(id.IssuerKeyIdentifier, id.SerialNumber, cancellationToken)
            .ConfigureAwait(false);

        if (record is null)
        {
            return null;
        }

        TemplateStanding standing = profiles.StandingOf(record);
        DateTime now = clock.GetUtcNow().UtcDateTime;

        if (!record.IsRevoked && !record.IsReplaced && record.IsStale(standing) && record.AdviseRenewal(now))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await records.SaveAsync(cancellationToken).ConfigureAwait(false);
        }

        return RenewalWindow.For(record, standing, now);
    }
}
