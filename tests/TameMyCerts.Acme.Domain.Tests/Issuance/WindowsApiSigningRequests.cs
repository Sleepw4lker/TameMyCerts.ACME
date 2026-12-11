namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// CSRs built with the Windows enrollment API (CertEnroll's <c>CX509CertificateRequestPkcs10</c>, which
/// certreq uses) on Windows 11 build 10.0.26300, from Windows PowerShell 5.1, with a user key in the
/// Microsoft Software Key Storage Provider that was deleted afterwards. Each asks for
/// windows-api.example.test and www.windows-api.example.test, and carries what CertEnroll adds: the
/// client information (<c>1.3.6.1.4.1.311.21.20</c>, ClientIdCertReq), the operating system version
/// (<c>1.3.6.1.4.1.311.13.2.3</c>, <c>10.0.26300.2</c>), the enrollment CSP (<c>1.3.6.1.4.1.311.13.2.2</c>)
/// and the extension request with the names and a subject key identifier, in that order.
/// </summary>
/// <remarks>
/// CertEnroll's defaults would name the machine, its user and the process in the client information,
/// so the request was built with <c>ClientId</c> set to none and the three attributes written with
/// CertEnroll's own encoders (<c>CX509AttributeClientId</c>, which writes the client id with the three
/// names empty, <c>CX509AttributeOSVersion</c>, <c>CX509AttributeCspProvider</c>). Generated, never
/// edited: an edit breaks the signature. <c>certutil -dump</c> reads both with "Signature matches
/// Public Key". This file is compiled into the ACME Server's tests as well.
/// </remarks>
public static class WindowsApiSigningRequests
{
    /// <summary>The names both CSRs ask for.</summary>
    public static readonly string[] Names = ["windows-api.example.test", "www.windows-api.example.test"];

    /// <summary>The attributes both carry, in the order they carry them.</summary>
    public static readonly string[] Attributes =
    [
        "1.3.6.1.4.1.311.21.20",
        "1.3.6.1.4.1.311.13.2.3",
        "1.3.6.1.4.1.311.13.2.2",
        "1.2.840.113549.1.9.14",
    ];

    /// <summary>For an ECDSA P-256 key.</summary>
    public static byte[] EcdsaP256 => Convert.FromBase64String(
        "MIIB0TCCAXcCAQAwADBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEU5FqJp3Au9" +
        "XnJSwrusf7kDC/HbpeOBpREcZaroVE204OM6E30Tc7DZ3PuprxSUj3NsvvU5bV3O" +
        "ESQiFdkaNS2gggETMBgGCSsGAQQBgjcVFDELMAkCAQkMAAwADAAwHAYKKwYBBAGC" +
        "Nw0CAzEOFgwxMC4wLjI2MzAwLjIwZgYKKwYBBAGCNw0CAjFYMFYCAQAeTgBNAGkA" +
        "YwByAG8AcwBvAGYAdAAgAFMAbwBmAHQAdwBhAHIAZQAgAEsAZQB5ACAAUwB0AG8A" +
        "cgBhAGcAZQAgAFAAcgBvAHYAaQBkAGUAcgMBADBxBgkqhkiG9w0BCQ4xZDBiMEEG" +
        "A1UdEQQ6MDiCGHdpbmRvd3MtYXBpLmV4YW1wbGUudGVzdIIcd3d3LndpbmRvd3Mt" +
        "YXBpLmV4YW1wbGUudGVzdDAdBgNVHQ4EFgQU3TPVd4W0XujaNWmY9DHbjsX1aygw" +
        "CgYIKoZIzj0EAwIDSAAwRQIgHmxKaUaze97pZhhafQ7/tHUtZBa/8/1kLlhXDgf+" +
        "Uz4CIQC/n9pFGT3a9WbYXW+AciSKlCqtaJH5KoTDQIGvo8Hx5g==");

    /// <summary>For an RSA key of 2048 bits.</summary>
    public static byte[] Rsa2048 => Convert.FromBase64String(
        "MIIDWjCCAkICAQAwADCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKJu" +
        "dCXzZa3q3jGrM0e57GMbn0fP97phvfBm2pkp4VAnwN3qlRVFb3WsZlYuEjrNG7HB" +
        "DtEToF/MkAQEyZ41FMWIrMuppRyyL8jQzYxZ6NafQ1uSiSVW4G7jpm9zrq0CYSNX" +
        "WxQ1w2o/Vl1r0LnZkq43ybip5vpL7+d0NxSivrTPoLmNdtWlLDBSdCsnHXp3PFAz" +
        "tCf4rkLcB4cTCzTb01JHYIwqWKmMEAyRbSGFP6wa6gOTisyjXgPvoltEqnV7EMJA" +
        "4IXgn14bMBIrx0OM0h4vv/iehBg9AIxf9TIP8eEwsdJDsyfj0xkrpugW9fbkLERf" +
        "48mHvEVDYqAriKK05TECAwEAAaCCARMwGAYJKwYBBAGCNxUUMQswCQIBCQwADAAM" +
        "ADAcBgorBgEEAYI3DQIDMQ4WDDEwLjAuMjYzMDAuMjBmBgorBgEEAYI3DQICMVgw" +
        "VgIBAB5OAE0AaQBjAHIAbwBzAG8AZgB0ACAAUwBvAGYAdAB3AGEAcgBlACAASwBl" +
        "AHkAIABTAHQAbwByAGEAZwBlACAAUAByAG8AdgBpAGQAZQByAwEAMHEGCSqGSIb3" +
        "DQEJDjFkMGIwQQYDVR0RBDowOIIYd2luZG93cy1hcGkuZXhhbXBsZS50ZXN0ghx3" +
        "d3cud2luZG93cy1hcGkuZXhhbXBsZS50ZXN0MB0GA1UdDgQWBBRZukXyQERTjF8o" +
        "GERPqKhDLtJpJDANBgkqhkiG9w0BAQsFAAOCAQEABAY4F7dRwslBydZzNxG+tME4" +
        "86SbFc18hwsKuT9RYoJCi/AQ/QmoLllG11Wz/9f4PueNFBw5/+fe2nvTbfFpFoE+" +
        "eB+HbWuwjGbRBvi9Bf0zZOUGJoDtC7uEjvU3G9ysRMAdPNQ7AIR8OhScn1JS+1D2" +
        "tPXA6q//dpk737rsxYItPVvBnyRx+mZqBlYE3c7qhpZ1eBmWJxqV6msJ00PGYrWA" +
        "EJVBVihAOkERNpjyyNZPSHdZYBWhPeUoq6AoKbQzelOHph8k1xwCvt5IFp7LHaok" +
        "PLR3ChSmKRaWSksDZPkyD6agA5kykajaYbGyNGb4tVTq3kJzVpUi4/Rc1kBl9A==");
}
