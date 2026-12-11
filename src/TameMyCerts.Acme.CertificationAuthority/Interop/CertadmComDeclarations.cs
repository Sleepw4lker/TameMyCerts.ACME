using System.Runtime.InteropServices;

namespace TameMyCerts.Acme.CertificationAuthority.Interop;

// Hand-written classic COM declarations (ADR 0018) of the administration client library,
// certadm.dll, which is part of Windows Server. Source: the Windows SDK header
// certadm.h (interface vtable, IIDs and CLSIDs) and the DISPIDs of the type library. THE ORDER OF
// THE METHODS IS THE ORDER OF THE VTABLE: see CertcliComDeclarations.cs for what a slot out of
// place does. ComInterfaceDeclarationTests pins names, DISPIDs and order; the lab run proves the
// calls.

/// <summary>The administration object: <c>CLSID_CCertAdmin</c>, <c>CertificateAuthority.Admin</c>.</summary>
[ComImport]
[Guid("37eabaf0-7fb6-11d0-8817-00a0c903b83c")]
internal class CCertAdmin
{
}

/// <summary>
/// <c>ICertAdmin2</c> of certadm.h. Vtable order: the ten methods of <c>ICertAdmin</c>
/// (IsValidCertificate through ImportCertificate), then the eleven added by <c>ICertAdmin2</c>,
/// through DeleteRow. A method taking a VARIANT by reference is declared <c>ref object</c>.
/// </summary>
[ComImport]
[Guid("f7c3ac41-b8ce-4fb4-aa58-3d1dc0e36b39")]
[InterfaceType(ComInterfaceType.InterfaceIsDual)]
internal interface ICertAdmin2
{
    // ICertAdmin
    [DispId(0x60020000)]
    int IsValidCertificate(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        [MarshalAs(UnmanagedType.BStr)] string serialNumber);

    [DispId(0x60020001)]
    int GetRevocationReason();

    [DispId(0x60020002)]
    void RevokeCertificate(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        [MarshalAs(UnmanagedType.BStr)] string serialNumber,
        int reason,
        DateTime date);

    [DispId(0x60020003)]
    void SetRequestAttributes(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        int requestId,
        [MarshalAs(UnmanagedType.BStr)] string attributes);

    [DispId(0x60020004)]
    void SetCertificateExtension(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        int requestId,
        [MarshalAs(UnmanagedType.BStr)] string extensionName,
        int type,
        int flags,
        [MarshalAs(UnmanagedType.Struct)] ref object value);

    [DispId(0x60020005)]
    void DenyRequest([MarshalAs(UnmanagedType.BStr)] string configuration, int requestId);

    [DispId(0x60020006)]
    int ResubmitRequest([MarshalAs(UnmanagedType.BStr)] string configuration, int requestId);

    [DispId(0x60020007)]
    void PublishCRL([MarshalAs(UnmanagedType.BStr)] string configuration, DateTime date);

    [DispId(0x60020008)]
    [return: MarshalAs(UnmanagedType.BStr)]
    string GetCRL([MarshalAs(UnmanagedType.BStr)] string configuration, int flags);

    [DispId(0x60020009)]
    int ImportCertificate(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        [MarshalAs(UnmanagedType.BStr)] string certificate,
        int flags);

    // ICertAdmin2
    [DispId(0x60030000)]
    void PublishCRLs([MarshalAs(UnmanagedType.BStr)] string configuration, DateTime date, int crlFlags);

    [DispId(0x60030001)]
    [return: MarshalAs(UnmanagedType.Struct)]
    object GetCAProperty(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        int propertyId,
        int propertyIndex,
        int propertyType,
        int flags);

    [DispId(0x60030002)]
    void SetCAProperty(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        int propertyId,
        int propertyIndex,
        int propertyType,
        [MarshalAs(UnmanagedType.Struct)] ref object value);

    [DispId(0x60030003)]
    int GetCAPropertyFlags([MarshalAs(UnmanagedType.BStr)] string configuration, int propertyId);

    [DispId(0x60030004)]
    [return: MarshalAs(UnmanagedType.BStr)]
    string GetCAPropertyDisplayName([MarshalAs(UnmanagedType.BStr)] string configuration, int propertyId);

    [DispId(0x60030005)]
    [return: MarshalAs(UnmanagedType.BStr)]
    string GetArchivedKey([MarshalAs(UnmanagedType.BStr)] string configuration, int requestId, int flags);

    [DispId(0x60030006)]
    [return: MarshalAs(UnmanagedType.Struct)]
    object GetConfigEntry(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        [MarshalAs(UnmanagedType.BStr)] string nodePath,
        [MarshalAs(UnmanagedType.BStr)] string entryName);

    [DispId(0x60030007)]
    void SetConfigEntry(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        [MarshalAs(UnmanagedType.BStr)] string nodePath,
        [MarshalAs(UnmanagedType.BStr)] string entryName,
        [MarshalAs(UnmanagedType.Struct)] ref object value);

    [DispId(0x60030008)]
    void ImportKey(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        int requestId,
        [MarshalAs(UnmanagedType.BStr)] string certificateHash,
        int flags,
        [MarshalAs(UnmanagedType.BStr)] string key);

    [DispId(0x60030009)]
    int GetMyRoles([MarshalAs(UnmanagedType.BStr)] string configuration);

    [DispId(0x6003000A)]
    int DeleteRow(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        int flags,
        DateTime date,
        int table,
        int rowId);
}
