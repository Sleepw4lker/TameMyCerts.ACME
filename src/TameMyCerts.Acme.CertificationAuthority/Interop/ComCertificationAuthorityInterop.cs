using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

namespace TameMyCerts.Acme.CertificationAuthority.Interop;

/// <summary>
/// The COM seam, spoken for real through hand-written classic COM declarations (ADR 0018).
/// </summary>
/// <remarks>
/// <para>
/// Both COM classes are in-process servers (<c>certcli.dll</c>, <c>certadm.dll</c>) with the
/// <c>Both</c> threading model, so they are called from whatever pool thread the client runs on,
/// and the DCOM connection to the Certification Authority lives inside them. That connection's
/// security blanket is therefore theirs to set, not this code's: <c>CoSetProxyBlanket</c> on the
/// runtime callable wrapper answers <c>E_NOINTERFACE</c>, because the wrapper is not a proxy (ADR
/// 0026). The client library has negotiated packet privacy itself since the CVE-2022-37976
/// hardening, which every supported platform (ADR 0016) carries.
/// </para>
/// <para>
/// Every object is created for one operation and released when it is disposed, so that a
/// connection cached inside it can neither be reused for another Certification Authority nor
/// outlive the CA it was made to.
/// </para>
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public sealed class ComCertificationAuthorityInterop : ICertificationAuthorityInterop
{
    private const string SanitizedNameField = "SanitizedName";
    private const string SanitizedShortNameField = "SanitizedShortName";
    private const string ConfigurationField = "Config";

    /// <inheritdoc/>
    public IReadOnlyList<CertificationAuthorityConfiguration> ReadConfigurations()
    {
        var configurations = (ICertConfig)new CCertConfig();

        try
        {
            List<CertificationAuthorityConfiguration> entries = [];
            int count = configurations.Reset(0);

            for (int index = 0; index < count; index++)
            {
                entries.Add(new CertificationAuthorityConfiguration(
                    configurations.GetField(SanitizedNameField),
                    configurations.GetField(ConfigurationField))
                {
                    SanitizedShortName = configurations.GetField(SanitizedShortNameField),
                });
                configurations.Next();
            }

            return entries;
        }
        finally
        {
            Marshal.FinalReleaseComObject(configurations);
        }
    }

    /// <inheritdoc/>
    public ICertificateRequestInterop OpenRequest(string configurationString) => new EnrollmentObject(configurationString);

    /// <inheritdoc/>
    public ICertificateAdministrationInterop OpenAdministration(string configurationString) => new AdministrationObject(configurationString);

    /// <inheritdoc/>
    public void LoadAdministrationLibrary() => Marshal.FinalReleaseComObject(new CCertAdmin());

    private sealed class EnrollmentObject(string configurationString) : ICertificateRequestInterop
    {
        private readonly ICertRequest2 _certRequest = (ICertRequest2)new CCertRequest();

        public int Submit(int flags, string request, string attributes) =>
            _certRequest.Submit(flags, request, attributes, configurationString);

        public int GetIssuedCertificate(int requestId, string serialNumber) =>
            _certRequest.GetIssuedCertificate(configurationString, requestId, serialNumber);

        public int GetRequestId() => _certRequest.GetRequestId();

        public int GetLastStatus() => _certRequest.GetLastStatus();

        public string? GetDispositionMessage() => _certRequest.GetDispositionMessage();

        public string? GetErrorMessageText(int status) => _certRequest.GetErrorMessageText(status, 0);

        public string GetCertificate(int flags) => _certRequest.GetCertificate(flags);

        public object GetCertificationAuthorityProperty(int propertyId, int propertyIndex, int propertyType) =>
            _certRequest.GetCAProperty(configurationString, propertyId, propertyIndex, propertyType, 0);

        public void Dispose() => Marshal.FinalReleaseComObject(_certRequest);
    }

    private sealed class AdministrationObject(string configurationString) : ICertificateAdministrationInterop
    {
        private readonly ICertAdmin2 _certAdmin = (ICertAdmin2)new CCertAdmin();

        public void RevokeCertificate(string serialNumber, int reason, DateTime revocationDate) =>
            _certAdmin.RevokeCertificate(configurationString, serialNumber, reason, revocationDate);

        public object GetCertificationAuthorityProperty(int propertyId, int propertyIndex, int propertyType) =>
            _certAdmin.GetCAProperty(configurationString, propertyId, propertyIndex, propertyType, 0);

        public void Dispose() => Marshal.FinalReleaseComObject(_certAdmin);
    }
}
