namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// A Servable Certificate Template as the directory offers it to ACME clients: the name a client
/// may give in <c>newOrder</c> and the description its user reads.
/// </summary>
/// <remarks>
/// The description names the key the template accepts after the template's own description,
/// always and in one form, because that key is the one thing a client's user must configure for an
/// Order to succeed, and the profiles map of draft-ietf-acme-profiles is the only place in the
/// protocol where a person can be told it before finalization refuses the CSR. Nothing else the
/// match reads is named: the extended key usages a CSR asks for only pick a template when no Profile is named, and never
/// decide whether a client is served, so naming them would send people configuring something that never decides.
/// </remarks>
/// <param name="Name">The Certificate Template's <c>cn</c>, spelled as the catalog holds it.</param>
/// <param name="Description">
/// The template's <c>displayName</c>, and the <c>cn</c> again when it has none, followed by the key
/// the template accepts in parentheses.
/// </param>
public sealed record Profile(string Name, string Description)
{
    /// <summary>The Profile a Servable Certificate Template is offered as.</summary>
    public static Profile Of(CertificateTemplate template) =>
        new(
            template.Name,
            $"{(template.DisplayName.Length is 0 ? template.Name : template.DisplayName)} ({template.Key.Describe()})");
}
