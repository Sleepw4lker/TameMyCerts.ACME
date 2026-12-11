namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// A Published Template the ACME Server has seen Servable at least once: its Certification
/// Authority's name and its Certificate Template's OID (ADR 0063). What tells a template that
/// stopped being Servable, which Admin Event 6110 reports, from one that never was, such as
/// <c>User</c> or <c>WebServer</c>.
/// </summary>
/// <remarks>
/// Kept in the database rather than in process memory (ADR 0005), so that a restart and every node
/// of a farm know it as well as the process that saw it. Never deleted: there are only ever as many
/// as there are Published Templates, and a template published again is the same template.
/// </remarks>
/// <param name="CertificationAuthorityName">The name of the Certification Authority that publishes it.</param>
/// <param name="CertificateTemplateOid">The <see cref="CertificateTemplate.Oid"/> of the Certificate Template.</param>
public sealed record ServedCertificateTemplate(string CertificationAuthorityName, string CertificateTemplateOid);
