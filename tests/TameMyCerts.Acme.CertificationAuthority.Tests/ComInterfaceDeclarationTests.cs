using System.Reflection;
using System.Runtime.InteropServices;
using TameMyCerts.Acme.CertificationAuthority.Interop;

namespace TameMyCerts.Acme.CertificationAuthority.Tests;

/// <summary>
/// The hand-written COM declarations, pinned to the Windows SDK headers: identifiers, DISPIDs and
/// above all the order of the methods.
/// </summary>
/// <remarks>
/// A dual interface is called through its vtable by slot (ADR 0018), so a method moved, inserted
/// or dropped calls another method of the Certification Authority without any error at compile
/// time, and the fast suite runs against fakes and could not see it. The lists below were derived
/// from <c>certcli.h</c> and <c>certadm.h</c> (and cross-checked against the type libraries'
/// DISPIDs); a change to a declaration has to change them in the same diff, where a reviewer sees
/// it. The metadata token is the order the runtime reads the declarations in.
/// </remarks>
public sealed class ComInterfaceDeclarationTests
{
    public static TheoryData<Type, string, string[]> Declarations => new()
    {
        {
            typeof(ICertConfig), "372fce34-4324-11d0-8810-00a0c903b83c",
            ["Reset:60020000", "Next:60020001", "GetField:60020002", "GetConfig:60020003"]
        },
        {
            typeof(ICertRequest2), "a4772988-4a85-4fa9-824e-b5cf5c16405a",
            [
                "Submit:60020000", "RetrievePending:60020001", "GetLastStatus:60020002", "GetRequestId:60020003",
                "GetDispositionMessage:60020004", "GetCACertificate:60020005", "GetCertificate:60020006",
                "GetIssuedCertificate:60030000", "GetErrorMessageText:60030001", "GetCAProperty:60030002",
                "GetCAPropertyFlags:60030003", "GetCAPropertyDisplayName:60030004", "GetFullResponseProperty:60030005"
            ]
        },
        {
            typeof(ICertAdmin2), "f7c3ac41-b8ce-4fb4-aa58-3d1dc0e36b39",
            [
                "IsValidCertificate:60020000", "GetRevocationReason:60020001", "RevokeCertificate:60020002",
                "SetRequestAttributes:60020003", "SetCertificateExtension:60020004", "DenyRequest:60020005",
                "ResubmitRequest:60020006", "PublishCRL:60020007", "GetCRL:60020008", "ImportCertificate:60020009",
                "PublishCRLs:60030000", "GetCAProperty:60030001", "SetCAProperty:60030002",
                "GetCAPropertyFlags:60030003", "GetCAPropertyDisplayName:60030004", "GetArchivedKey:60030005",
                "GetConfigEntry:60030006", "SetConfigEntry:60030007", "ImportKey:60030008", "GetMyRoles:60030009",
                "DeleteRow:6003000A"
            ]
        },
    };

    public static TheoryData<Type, string> Classes => new()
    {
        { typeof(CCertRequest), "98aff3f0-5524-11d0-8812-00a0c903b83c" },
        { typeof(CCertConfig), "372fce38-4324-11d0-8810-00a0c903b83c" },
        { typeof(CCertAdmin), "37eabaf0-7fb6-11d0-8817-00a0c903b83c" },
    };

    [Theory]
    [MemberData(nameof(Declarations))]
    public void An_interface_carries_the_header_IID_and_is_a_dual_COM_import(Type declaration, string iid, string[] _)
    {
        Assert.Equal(Guid.Parse(iid), declaration.GUID);
        Assert.True(declaration.IsImport);
        Assert.Equal(
            ComInterfaceType.InterfaceIsDual,
            declaration.GetCustomAttribute<InterfaceTypeAttribute>()!.Value);
        Assert.Empty(declaration.GetInterfaces());
    }

    [Theory]
    [MemberData(nameof(Declarations))]
    public void An_interface_declares_its_methods_in_header_order_with_the_DISPIDs_of_the_type_library(
        Type declaration, string _, string[] expected)
    {
        string[] actual = declaration
            .GetMethods()
            .OrderBy(method => method.MetadataToken)
            .Select(method => $"{method.Name}:{method.GetCustomAttribute<DispIdAttribute>()!.Value:X8}")
            .ToArray();

        Assert.Equal(expected, actual);
    }

    [Theory]
    [MemberData(nameof(Classes))]
    public void A_class_carries_the_header_CLSID_and_is_a_COM_import(Type declaration, string clsid)
    {
        Assert.Equal(Guid.Parse(clsid), declaration.GUID);
        Assert.True(declaration.IsImport);
    }

    [Fact]
    public void No_method_swallows_an_HRESULT_so_that_a_failure_still_surfaces_as_a_COMException()
    {
        // CertificationAuthorityClient reads COMException.HResult; PreserveSig would hand the
        // HRESULT back as the return value instead.
        IEnumerable<MethodInfo> methods = new[] { typeof(ICertConfig), typeof(ICertRequest2), typeof(ICertAdmin2) }
            .SelectMany(declaration => declaration.GetMethods());

        Assert.All(
            methods,
            method => Assert.False(method.GetMethodImplementationFlags().HasFlag(MethodImplAttributes.PreserveSig)));
    }
}
