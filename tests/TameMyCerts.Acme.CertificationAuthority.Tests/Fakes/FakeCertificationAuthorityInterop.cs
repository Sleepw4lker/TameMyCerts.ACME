using TameMyCerts.Acme.CertificationAuthority.Interop;

namespace TameMyCerts.Acme.CertificationAuthority.Tests.Fakes;

/// <summary>
/// Stands in for the COM seam. Each opened object records what it was bound to and what was asked
/// of it, and answers with what the test scripted, so that a test says what ADCS did and asserts
/// what the ACME Server made of it.
/// </summary>
public sealed class FakeCertificationAuthorityInterop : ICertificationAuthorityInterop
{
    public List<CertificationAuthorityConfiguration> Configurations { get; } = [];

    public List<FakeCertificateRequest> OpenedRequests { get; } = [];

    public List<FakeCertificateAdministration> OpenedAdministrations { get; } = [];

    /// <summary>What the next submission answers with.</summary>
    public ScriptedResponse Response { get; set; } = new();

    /// <summary>Set to have the administration library fail to load.</summary>
    public Exception? AdministrationLibraryFailure { get; set; }

    /// <summary>Set to have every administration call fail, the way the CA refusing it would.</summary>
    public Exception? AdministrationFailure { get; set; }

    public int AdministrationLibraryLoads { get; private set; }

    public int Enumerations { get; private set; }

    public IReadOnlyList<CertificationAuthorityConfiguration> ReadConfigurations()
    {
        Enumerations++;

        return [.. Configurations];
    }

    public ICertificateRequestInterop OpenRequest(string configurationString)
    {
        FakeCertificateRequest request = new(configurationString, Response);
        OpenedRequests.Add(request);

        return request;
    }

    public ICertificateAdministrationInterop OpenAdministration(string configurationString)
    {
        FakeCertificateAdministration administration = new(configurationString, AdministrationFailure);
        OpenedAdministrations.Add(administration);

        return administration;
    }

    public void LoadAdministrationLibrary()
    {
        AdministrationLibraryLoads++;

        if (AdministrationLibraryFailure is not null)
        {
            throw AdministrationLibraryFailure;
        }
    }

    public sealed class ScriptedResponse
    {
        public int Disposition { get; set; }

        public int RequestId { get; set; }

        public int LastStatus { get; set; }

        /// <summary>Null for the NULL BSTR certcli may return, which the runtime marshals as a null string.</summary>
        public string? DispositionMessage { get; set; } = string.Empty;

        /// <summary>Null for the NULL BSTR certcli may return, which the runtime marshals as a null string.</summary>
        public string? ErrorMessageText { get; set; } = string.Empty;

        /// <summary>What reading the answer fails with after the submission returned, by the getter: <c>GetRequestId</c>, <c>GetLastStatus</c>, <c>GetDispositionMessage</c> or <c>GetErrorMessageText</c>.</summary>
        public Dictionary<string, Exception> AnswerFailures { get; } = [];

        /// <summary>What <c>GetCertificate</c> returns, by the flags it is asked with.</summary>
        public Dictionary<int, string> Certificates { get; } = [];

        public Exception? SubmitFailure { get; set; }

        public Exception? PropertyFailure { get; set; }

        /// <summary>What reading one property fails with, by property identifier.</summary>
        public Dictionary<int, Exception> PropertyFailures { get; } = [];

        /// <summary>What reading one property answers, by property identifier; the CA's name otherwise.</summary>
        public Dictionary<int, object> Properties { get; } = [];

        /// <summary>What <c>GetIssuedCertificate</c> answers: the disposition of the request looked up.</summary>
        public int RetrievalDisposition { get; set; }

        public Exception? RetrievalFailure { get; set; }
    }

    public sealed class FakeCertificateRequest(string configurationString, ScriptedResponse response) : ICertificateRequestInterop
    {
        public string ConfigurationString { get; } = configurationString;

        public (int Flags, string Request, string Attributes)? Submitted { get; private set; }

        /// <summary>The one keyed lookup this object performed, if any: by request identifier, or by serial number.</summary>
        public (int RequestId, string SerialNumber)? Retrieved { get; private set; }

        public List<(int PropertyId, int PropertyIndex, int PropertyType)> PropertiesRead { get; } = [];

        public bool Disposed { get; private set; }

        public int Submit(int flags, string request, string attributes)
        {
            Submitted = (flags, request, attributes);

            if (response.SubmitFailure is not null)
            {
                throw response.SubmitFailure;
            }

            return response.Disposition;
        }

        public int GetIssuedCertificate(int requestId, string serialNumber)
        {
            Retrieved = (requestId, serialNumber);

            if (response.RetrievalFailure is not null)
            {
                throw response.RetrievalFailure;
            }

            return response.RetrievalDisposition;
        }

        public int GetRequestId() => Answer(nameof(GetRequestId), response.RequestId);

        public int GetLastStatus() => Answer(nameof(GetLastStatus), response.LastStatus);

        public string? GetDispositionMessage() => Answer(nameof(GetDispositionMessage), response.DispositionMessage);

        public string? GetErrorMessageText(int status) =>
            Answer(nameof(GetErrorMessageText), status == response.LastStatus ? response.ErrorMessageText : $"unexpected status 0x{status:X8}");

        private T Answer<T>(string getter, T value) =>
            response.AnswerFailures.TryGetValue(getter, out Exception? failure) ? throw failure : value;

        public string GetCertificate(int flags) => response.Certificates[flags];

        public object GetCertificationAuthorityProperty(int propertyId, int propertyIndex, int propertyType)
        {
            PropertiesRead.Add((propertyId, propertyIndex, propertyType));

            if (response.PropertyFailure is not null)
            {
                throw response.PropertyFailure;
            }

            if (response.PropertyFailures.TryGetValue(propertyId, out Exception? failure))
            {
                throw failure;
            }

            return response.Properties.TryGetValue(propertyId, out object? value) ? value : "CONTOSO-ISSUING-CA";
        }

        public void Dispose() => Disposed = true;
    }

    public sealed class FakeCertificateAdministration(string configurationString, Exception? failure) : ICertificateAdministrationInterop
    {
        public string ConfigurationString { get; } = configurationString;

        public List<(string SerialNumber, int Reason, DateTime Date)> Revoked { get; } = [];

        public List<(int PropertyId, int PropertyIndex, int PropertyType)> PropertiesRead { get; } = [];

        public bool Disposed { get; private set; }

        public void RevokeCertificate(string serialNumber, int reason, DateTime revocationDate)
        {
            Revoked.Add((serialNumber, reason, revocationDate));
            Fail();
        }

        public object GetCertificationAuthorityProperty(int propertyId, int propertyIndex, int propertyType)
        {
            PropertiesRead.Add((propertyId, propertyIndex, propertyType));
            Fail();

            return "CONTOSO-ISSUING-CA";
        }

        private void Fail()
        {
            if (failure is not null)
            {
                throw failure;
            }
        }

        public void Dispose() => Disposed = true;
    }
}
