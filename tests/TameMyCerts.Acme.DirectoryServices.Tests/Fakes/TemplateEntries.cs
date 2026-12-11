using System.Buffers.Binary;
using TameMyCerts.Acme.DirectoryServices.Ports;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Fakes;

/// <summary>Certificate Template objects as the directory returns them, for tests that need one whole.</summary>
internal static class TemplateEntries
{
    /// <summary>The property set the console writes for an RSA template with a key storage provider, as a lab export shows it.</summary>
    public const string RsaPropertySet =
        "msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-Hash-Algorithm`PZPWSTR`SHA1`msPKI-Key-Usage`DWORD`16777215`" +
        "msPKI-Symmetric-Algorithm`PZPWSTR`3DES`msPKI-Symmetric-Key-Length`DWORD`168`";

    /// <summary>A version 4 Offline Template for TLS server certificates: Servable with nothing more than Enroll.</summary>
    public static CertificateTemplateEntry Servable(string name, byte[] securityDescriptor) =>
        new(
            name,
            TestOids.For(name),
            "ACME " + name,
            Flags: 0x20241,
            CertificateNameFlags: 0x1,
            EnrollmentFlags: 0,
            Revision: 100,
            OverlapPeriod: PkiPeriodBytes(TimeSpan.FromDays(42)),
            securityDescriptor,
            SchemaVersion: 4,
            RequestAgentSignatureCount: 0,
            PrivateKeyFlags: 0,
            RequestAgentApplicationPolicies: [RsaPropertySet],
            RequestAgentIssuancePolicies: [],
            ExtendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
            MinimumKeySize: 2048,
            SupersededTemplates: [],
            ExpirationPeriod: PkiPeriodBytes(TimeSpan.FromDays(365)));

    /// <summary>The PKI_PERIOD encoding: eight little-endian bytes of the duration in 100-nanosecond intervals, negated.</summary>
    public static byte[] PkiPeriodBytes(TimeSpan period)
    {
        byte[] value = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(value, -period.Ticks);

        return value;
    }
}
