namespace TameMyCerts.Acme.DirectoryServices.Ports;

/// <summary>
/// An <c>msPKI-Enterprise-Oid</c> object under <c>CN=OID,CN=Public Key Services,CN=Services</c> in
/// the configuration naming context: an object identifier the forest defines, with the name the
/// Certificate Templates console shows for it.
/// </summary>
/// <remarks>
/// The container, the object class and the attribute that holds the OID itself
/// (<c>msPKI-Cert-Template-OID</c>, the name it has on the OID objects as on the templates) are the
/// ones the sibling TameMyCerts project's test lab uses when it creates a template's OID object
/// (<c>CN=OID,CN=Public Key Services,CN=Services</c>, filtered on <c>msPKI-Cert-Template-OID</c>,
/// named by <c>displayName</c>). The <c>flags</c> attribute of such an object says which kind of
/// OID it is, as MS-ADSC documents the class: 1 a Certificate Template, 2 an issuance policy,
/// 3 an application policy. MS-CRTD, which describes the template side, does not cover them.
/// </remarks>
/// <param name="Oid">The object identifier, from <c>msPKI-Cert-Template-OID</c>.</param>
/// <param name="DisplayName">The <c>displayName</c>; empty when the object has none.</param>
/// <param name="Flags">The <c>flags</c> attribute: the kind of OID; 0 when absent.</param>
public sealed record EnterpriseOidEntry(string Oid, string DisplayName, int Flags);
