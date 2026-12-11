namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// What the catalog says now about the Certificate Template a certificate was issued from: the
/// template itself, wherever it is published, whether a renewal of the certificate would be issued
/// at all, and whether it would move to a successor. The facts a Renewal Window is derived from
/// (ADR 0012, ADR 0062).
/// </summary>
/// <param name="Live">
/// The template as some Certification Authority publishes it, Servable or not, or null when it is in
/// no Certification Authority's view.
/// </param>
/// <param name="MovesToSuccessor">
/// Whether the template is a Superseded Template, named by a Servable Certificate Template in its
/// Superseded Templates list, and a renewal of the same request would be issued from a Servable
/// Certificate Template that names it there (ADR 0062). Never true merely because the template
/// stopped being Servable: that cannot tell a retirement from an outage. Never true when the
/// renewal would be refused, would land on the same template again, or would land on a third
/// template that does not name it.
/// </param>
/// <param name="RenewalSelected">
/// Whether choosing a template for a renewal of the same request now, as finalization would, selects
/// one: the template itself when the Order named a Profile and the template is Servable, otherwise
/// any Servable template. A Template Revision increment advises renewal only when it does (ADR 0012).
/// </param>
public sealed record TemplateStanding(CertificateTemplate? Live, bool MovesToSuccessor, bool RenewalSelected);
