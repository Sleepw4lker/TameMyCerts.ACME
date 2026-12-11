using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>
/// An Order that <see cref="OrderAdmission"/> admitted and that has not been placed yet: exempt
/// under the Renewal Exemption of the certificate it renews, or counted against the limits. Only
/// <see cref="OrderAdmission.PlaceAsync"/> places it, since only the save decides whether the
/// exemption still stands (ADR 0049).
/// </summary>
public sealed record Admission
{
    internal Admission(
        Account account,
        IReadOnlyList<Identifier> identifiers,
        RequestOrigin origin,
        string address,
        IssuanceRecord? renewed)
    {
        Account = account;
        Identifiers = identifiers;
        Origin = origin;
        Address = address;
        Renewed = renewed;
    }

    /// <summary>
    /// The Issuance Record of the certificate whose Renewal Exemption the Order is admitted under,
    /// or null when the Order is counted.
    /// </summary>
    public IssuanceRecord? Renewed { get; private init; }

    /// <summary>
    /// Whether the Order took no newOrder permit and no Identifier budget, and was spared the
    /// duplicate certificate limit, because it renews <see cref="Renewed"/>.
    /// </summary>
    [MemberNotNullWhen(true, nameof(Renewed))]
    public bool IsExempt => Renewed is not null;

    internal Account Account { get; }

    internal IReadOnlyList<Identifier> Identifiers { get; }

    internal RequestOrigin Origin { get; }

    internal string Address { get; }

    /// <summary>The same Order, counted after all: what an Order that lost its exemption is admitted as.</summary>
    internal Admission Counted() => this with { Renewed = null };
}
