using System.Runtime.InteropServices;

namespace TameMyCerts.Acme.CertificationAuthority.Interop;

// Hand-written classic COM declarations (ADR 0018) of the enrollment client library, certcli.dll.
// Source: the Windows SDK header certcli.h (interface vtables, IIDs and CLSIDs) and the DISPIDs of
// the type library. THE ORDER OF THE METHODS IS THE ORDER OF THE VTABLE: a dual interface is
// called through its vtable by slot, so every method up to the last one this project calls has to
// stand here exactly as in the header, and a slot out of place calls another method without any
// error at compile time. ComInterfaceDeclarationTests pins names, DISPIDs and order; the lab run
// proves the calls.
//
// IUnknown and IDispatch, the first seven slots of every interface below, are supplied by the
// runtime for InterfaceIsDual. An interface that derives from another in the header repeats the
// base interface's methods first, in the header's order, instead of inheriting them in C#.

/// <summary>The enrollment object: <c>CLSID_CCertRequest</c>, <c>CertificateAuthority.Request</c>.</summary>
[ComImport]
[Guid("98aff3f0-5524-11d0-8812-00a0c903b83c")]
internal class CCertRequest
{
}

/// <summary>The Certification Authority config set: <c>CLSID_CCertConfig</c>, <c>CertificateAuthority.Config</c>.</summary>
[ComImport]
[Guid("372fce38-4324-11d0-8810-00a0c903b83c")]
internal class CCertConfig
{
}

/// <summary>
/// <c>ICertConfig</c> of certcli.h, vtable order: Reset, Next, GetField, GetConfig. Its
/// <c>ICertConfig2</c> adds <c>SetSharedFolder</c> after them and is not used.
/// </summary>
[ComImport]
[Guid("372fce34-4324-11d0-8810-00a0c903b83c")]
[InterfaceType(ComInterfaceType.InterfaceIsDual)]
internal interface ICertConfig
{
    [DispId(0x60020000)]
    int Reset(int index);

    [DispId(0x60020001)]
    int Next();

    [DispId(0x60020002)]
    [return: MarshalAs(UnmanagedType.BStr)]
    string GetField([MarshalAs(UnmanagedType.BStr)] string fieldName);

    [DispId(0x60020003)]
    [return: MarshalAs(UnmanagedType.BStr)]
    string GetConfig(int flags);
}

/// <summary>
/// <c>ICertRequest2</c> of certcli.h. Vtable order: the seven methods of <c>ICertRequest</c>
/// (Submit through GetCertificate), then the six added by <c>ICertRequest2</c>, through
/// GetFullResponseProperty. <c>ICertRequest3</c>, which adds more behind them, is not used.
/// </summary>
[ComImport]
[Guid("a4772988-4a85-4fa9-824e-b5cf5c16405a")]
[InterfaceType(ComInterfaceType.InterfaceIsDual)]
internal interface ICertRequest2
{
    // ICertRequest
    [DispId(0x60020000)]
    int Submit(
        int flags,
        [MarshalAs(UnmanagedType.BStr)] string request,
        [MarshalAs(UnmanagedType.BStr)] string attributes,
        [MarshalAs(UnmanagedType.BStr)] string configuration);

    [DispId(0x60020001)]
    int RetrievePending(int requestId, [MarshalAs(UnmanagedType.BStr)] string configuration);

    [DispId(0x60020002)]
    int GetLastStatus();

    [DispId(0x60020003)]
    int GetRequestId();

    [DispId(0x60020004)]
    [return: MarshalAs(UnmanagedType.BStr)]
    string? GetDispositionMessage();

    [DispId(0x60020005)]
    [return: MarshalAs(UnmanagedType.BStr)]
    string GetCACertificate(int exchangeCertificate, [MarshalAs(UnmanagedType.BStr)] string configuration, int flags);

    [DispId(0x60020006)]
    [return: MarshalAs(UnmanagedType.BStr)]
    string GetCertificate(int flags);

    // ICertRequest2
    [DispId(0x60030000)]
    int GetIssuedCertificate(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        int requestId,
        [MarshalAs(UnmanagedType.BStr)] string serialNumber);

    [DispId(0x60030001)]
    [return: MarshalAs(UnmanagedType.BStr)]
    string? GetErrorMessageText(int hrMessage, int flags);

    [DispId(0x60030002)]
    [return: MarshalAs(UnmanagedType.Struct)]
    object GetCAProperty(
        [MarshalAs(UnmanagedType.BStr)] string configuration,
        int propertyId,
        int propertyIndex,
        int propertyType,
        int flags);

    [DispId(0x60030003)]
    int GetCAPropertyFlags([MarshalAs(UnmanagedType.BStr)] string configuration, int propertyId);

    [DispId(0x60030004)]
    [return: MarshalAs(UnmanagedType.BStr)]
    string GetCAPropertyDisplayName([MarshalAs(UnmanagedType.BStr)] string configuration, int propertyId);

    [DispId(0x60030005)]
    [return: MarshalAs(UnmanagedType.Struct)]
    object GetFullResponseProperty(int propertyId, int propertyIndex, int propertyType, int flags);
}
