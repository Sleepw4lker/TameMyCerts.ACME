namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// The names of the request attributes the ACME Server adds to a submission (ADR 0087), in the
/// order they are sent. CamelCase with a <c>TmcAcme</c> prefix, in the style of the attributes AD CS
/// itself keeps (<c>CertificateTemplate</c>, <c>RequesterName</c>).
/// </summary>
public static class RequestAttributeNames
{
    /// <summary>The finalize request's source address. Personal data; the setting <c>Acme:Issuance:RecordClientInRequest</c> leaves it out.</summary>
    public const string ClientIp = "TmcAcmeClientIp";

    /// <summary>The finalize request's User-Agent. Personal data: <c>Acme:Issuance:RecordClientInRequest</c> leaves it out.</summary>
    public const string ClientUserAgent = "TmcAcmeClientUserAgent";

    /// <summary>The Account URL.</summary>
    public const string Account = "TmcAcmeAccount";

    /// <summary>The Order URL.</summary>
    public const string Order = "TmcAcmeOrder";

    /// <summary>The correlation ID Audit Event 2000 carries.</summary>
    public const string CorrelationId = "TmcAcmeCorrelationId";

    /// <summary>The distinct Challenge types that proved the Order's names, sorted, comma-separated, without the names.</summary>
    public const string Validations = "TmcAcmeValidations";

    /// <summary>The serial number of the Predecessor Certificate, when the Order named one.</summary>
    public const string Replaces = "TmcAcmeReplaces";

    /// <summary>The version of the ACME Server.</summary>
    public const string ServerVersion = "TmcAcmeServerVersion";
}
