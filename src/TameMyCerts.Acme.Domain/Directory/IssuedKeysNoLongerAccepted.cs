using System.Globalization;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// The Servable Certificate Templates that no longer accept the keys of unexpired certificates
/// issued from them: the <c>TemplateNoLongerAcceptsIssuedKeys</c> warning of the Readiness Report
/// and Admin Event 6114 (ADR 0012).
/// </summary>
/// <remarks>
/// A template whose algorithm or minimum key size was changed in place refuses every client that
/// renews with the key it was issued for, and renewal information advises none of them, so nothing
/// else tells the administrator which clients need reconfiguring. The answer is read from the
/// Issuance Records, which keep each certificate's key and template OID, against the view in place:
/// it is the same on every node, survives a restart, and covers a change made while the ACME Server
/// was stopped. A certificate that was revoked or replaced is not counted, since its holder no longer
/// renews it.
/// </remarks>
public static class IssuedKeysNoLongerAccepted
{
    /// <summary>
    /// Every Servable template, in the order given, that refuses at least one kind of key the counts
    /// name for its OID, with those kinds and how many certificates hold them. A template whose OID
    /// another template shares is left out, since which of the two the certificates came from
    /// cannot be told (ADR 0063).
    /// </summary>
    /// <param name="servable">The Servable Certificate Templates of the view in place.</param>
    /// <param name="issued">The unexpired certificates, counted by template OID and key.</param>
    public static IReadOnlyList<RefusedIssuedKeys> Find(IReadOnlyList<CertificateTemplate> servable, IReadOnlyList<IssuedKeyCount> issued)
    {
        List<RefusedIssuedKeys> refused = [];

        foreach (CertificateTemplate template in servable.Where(template => template.IsIdentifiable))
        {
            IssuedKeyCount[] counts =
            [
                .. issued
                    .Where(count => string.Equals(count.CertificateTemplateOid, template.Oid, StringComparison.Ordinal)
                        && !template.Key.Accepts(count.Key))
                    .OrderBy(count => count.KeyAlgorithmOid, StringComparer.Ordinal)
                    .ThenBy(count => count.RsaKeySize),
            ];

            if (counts.Length > 0)
            {
                refused.Add(new RefusedIssuedKeys(template, [.. counts.Select(count => count.Key)], counts.Sum(count => count.Certificates)));
            }
        }

        return refused;
    }

    /// <summary>A kind of key as a sentence names it: <see cref="KeyShape.Phrase"/>.</summary>
    public static string Phrase(KeyShape key) => key.Phrase();
}

/// <summary>How many unexpired certificates issued from one Certificate Template hold one kind of key.</summary>
/// <param name="CertificateTemplateOid">The template's OID, as the Issuance Records keep it.</param>
/// <param name="KeyAlgorithmOid">The key's algorithm, as <see cref="KeyShape.AlgorithmOid"/> spells it.</param>
/// <param name="RsaKeySize">The modulus size of an RSA key, and zero for every other kind.</param>
/// <param name="Certificates">How many certificates.</param>
public sealed record IssuedKeyCount(string CertificateTemplateOid, string KeyAlgorithmOid, int RsaKeySize, int Certificates)
{
    /// <summary>The kind of key, rebuilt as the Issuance Record's own is.</summary>
    public KeyShape Key => KeyShape.Recorded(KeyAlgorithmOid, RsaKeySize);
}

/// <summary>A Servable Certificate Template and the keys of its unexpired certificates it refuses.</summary>
/// <param name="Template">The template.</param>
/// <param name="Keys">The kinds of keys it refuses, ordered by algorithm and size.</param>
/// <param name="Certificates">How many unexpired certificates hold one of them.</param>
public sealed record RefusedIssuedKeys(CertificateTemplate Template, IReadOnlyList<KeyShape> Keys, int Certificates)
{
    /// <summary>The kinds of keys as one phrase.</summary>
    public string KeysText => string.Join(" or ", Keys.Select(key => key.Phrase()));

    /// <summary>The Readiness Report's warning, with how many Accounts hold those certificates.</summary>
    /// <param name="accounts">How many distinct Accounts the certificates were issued to.</param>
    public TemplateSelectionWarning Warning(int accounts) =>
        new TemplateSelectionWarning(
            "TemplateNoLongerAcceptsIssuedKeys",
            $"Certificate Template '{Template.Name}' no longer accepts {KeysText}, and {Counted(Certificates, "unexpired certificate")} " +
            $"issued from it to {Counted(accounts, "Account")} {(Certificates is 1 ? "holds" : "hold")} such a key. A client that renews " +
            "with its key, as one that reuses its key does, is refused, and renewal information does not advise it to renew. " +
            "Reconfigure those clients for a key the template accepts, or restore the template's key settings and move the " +
            "clients with a successor instead.");

    private static string Counted(int count, string noun) =>
        $"{count.ToString(CultureInfo.InvariantCulture)} {noun}{(count is 1 ? string.Empty : "s")}";
}
