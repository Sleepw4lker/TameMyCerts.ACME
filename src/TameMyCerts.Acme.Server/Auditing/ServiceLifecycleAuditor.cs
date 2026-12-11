using System.Reflection;
using System.Runtime.InteropServices;
using TameMyCerts.Acme.DirectoryServices.Configuration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Server.Capacity;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Logging;
using TameMyCerts.Acme.Server.RateLimiting;
using TameMyCerts.Acme.Server.Revocation;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// Writes the Audit Events of the ACME Server's own life: started, with what it is and what it
/// serves, and stopped. A configuration reload is the <see cref="ConfigurationReload"/>'s.
/// </summary>
/// <remarks>
/// The start event is the fastest answer to "it worked last week": version, platform, a summary
/// of the configuration and how many Published Templates are Servable. It is written once the host
/// has started, after discovery has run, so that the count is real. Secrets are never in the
/// summary: the connection string is named as present, never quoted.
/// </remarks>
public sealed partial class ServiceLifecycleAuditor(
    IHostApplicationLifetime lifetime,
    IConfiguration configuration,
    ICertificationAuthorityCatalog catalog,
    IAuditSink audit,
    CorrelationContext correlation,
    ILogger<ServiceLifecycleAuditor> logger) : IHostedService, IDisposable
{
    /// <summary>The setting the Terms of Service are named by, as the Diagnostic Log states it.</summary>
    public const string TermsOfServiceSetting = "Acme:TermsOfServiceUrl";

    /// <summary>The correlation identifier the start event carries, there being no request to take one from.</summary>
    public const string StartupCorrelationId = "startup";

    /// <summary>The correlation identifier the stop event carries.</summary>
    public const string ShutdownCorrelationId = "shutdown";

    private CancellationTokenRegistration _started;
    private CancellationTokenRegistration _stopping;

    /// <summary>
    /// Subscribes to the host's started and stopping notifications; the events themselves are
    /// written when those fire.
    /// </summary>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        _started = lifetime.ApplicationStarted.Register(RecordStarted);
        _stopping = lifetime.ApplicationStopping.Register(RecordStopping);

        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>Stops listening for the host's started and stopping notifications.</summary>
    public void Dispose()
    {
        _started.Dispose();
        _stopping.Dispose();
    }

    /// <summary>The version as built: the informational version when there is one, the assembly version otherwise.</summary>
    public static string Version { get; } = DescribeVersion(typeof(ServiceLifecycleAuditor).Assembly);

    /// <summary>
    /// The assembly version behind <see cref="Version"/>: the same major, minor and patch, stamped
    /// by the same build, without the build number or the commit.
    /// </summary>
    public static System.Version AssemblyVersion { get; } = typeof(ServiceLifecycleAuditor).Assembly.GetName().Version!;

    /// <summary>The operating system and runtime, as the runtime describes them.</summary>
    public static string Platform { get; } =
        $"{RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture}); {RuntimeInformation.FrameworkDescription}";

    /// <summary>
    /// The version an assembly carries: the informational one, which the build stamps with the
    /// commit, or the plain assembly version when there is none. A loaded assembly always has
    /// the latter, 0.0.0.0 at worst.
    /// </summary>
    public static string DescribeVersion(Assembly assembly) =>
        assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? assembly.GetName().Version!.ToString();

    /// <summary>
    /// The configuration in one line: what an administrator would want to compare against last
    /// week's, with the connection string named as set or not and never quoted.
    /// </summary>
    public static string Summarize(IConfiguration configuration)
    {
        string Value(string key) => ConfigurationChangeSummary.ValueOf(configuration.GetSection(key)) ?? "(default)";

        // All eleven limits are reported, each as the pair it is configured as rather than by its
        // switch: any of them may have been resized, and one that is missing here is one an
        // administrator cannot rule out when clients are refused.
        string Limit(string policy) =>
            $"{Value($"{RateLimitingOptions.SectionName}:{policy}:PermitLimit")}" +
            $"/{Value($"{RateLimitingOptions.SectionName}:{policy}:Window")}";

        // The duplicate certificate limit is configured as a count and a window like the rest.
        string DuplicateCertificateLimit() =>
            $"{Value($"{RateLimitingOptions.SectionName}:{nameof(RateLimitingOptions.DuplicateCertificate)}:Count")}" +
            $"/{Value($"{RateLimitingOptions.SectionName}:{nameof(RateLimitingOptions.DuplicateCertificate)}:Window")}";

        string connectionString =
            string.IsNullOrEmpty(configuration[$"{AcmeServerOptions.SectionName}:{nameof(AcmeServerOptions.ConnectionString)}"])
                ? "(not set)"
                : "(set)";

        return string.Join("; ",
        [
            $"BaseUrl={Value($"{AcmeServerOptions.SectionName}:{nameof(AcmeServerOptions.BaseUrl)}")}",
            $"ConnectionString={connectionString}",
            $"TermsOfServiceUrl={TermsOfServiceInEffect(configuration)}",
            $"Discovery:RefreshInterval={Value($"{DiscoveryOptions.SectionName}:{nameof(DiscoveryOptions.RefreshInterval)}")}",
            $"Database:SizeLimitBytes={Value(DatabaseCapacityOptions.SectionName + ":SizeLimitBytes")}",
            $"Validation:RetryDelays={Value($"{ValidationOptions.SectionName}:{nameof(ValidationOptions.RetryDelays)}")}",
            $"RateLimiting:Enabled={Value($"{RateLimitingOptions.SectionName}:{nameof(RateLimitingOptions.Enabled)}")}",
            $"RateLimiting:NewAccount={Limit(nameof(RateLimitingOptions.NewAccount))}",
            $"RateLimiting:Nonce={Limit(nameof(RateLimitingOptions.Nonce))}",
            $"RateLimiting:CertificateRetrieval={Limit(nameof(RateLimitingOptions.CertificateRetrieval))}",
            $"RateLimiting:NewOrder={Limit(nameof(RateLimitingOptions.NewOrder))}",
            $"RateLimiting:NewOrderIdentifiers={Limit(nameof(RateLimitingOptions.NewOrderIdentifiers))}",
            $"RateLimiting:ChallengeAttempt={Limit(nameof(RateLimitingOptions.ChallengeAttempt))}",
            $"RateLimiting:FailedValidation={Limit(nameof(RateLimitingOptions.FailedValidation))}",
            $"RateLimiting:KeyChange={Limit(nameof(RateLimitingOptions.KeyChange))}",
            $"RateLimiting:VerificationFailure={Limit(nameof(RateLimitingOptions.VerificationFailure))}",
            $"RateLimiting:RevocationRefusal={Limit(nameof(RateLimitingOptions.RevocationRefusal))}",
            $"RateLimiting:DuplicateCertificate={DuplicateCertificateLimit()}",
            $"Revocation:Enabled={Value(RevocationOptions.SectionName + ":Enabled")}",
            $"DiagnosticLog:Directory={Value(DiagnosticLogOptions.SectionName + ":Directory")}",
        ]);
    }

    /// <summary>
    /// The Terms of Service URL as configured, or <c>(none)</c>: whether agreement is being
    /// required is the first thing to know when a client's registration is refused.
    /// </summary>
    public static string TermsOfServiceInEffect(IConfiguration configuration)
    {
        string? url = configuration[TermsOfServiceSetting];

        return string.IsNullOrWhiteSpace(url) ? "(none)" : url;
    }

    private void RecordStarted()
    {
        int servable = catalog.DiscoveryView.ServableCount;

        // The validation settings announce themselves the same way; this one is startup-only, so
        // once is the whole story until the next recycle.
        string termsOfService = TermsOfServiceInEffect(configuration);
        Log.TermsOfServiceInEffect(logger, TermsOfServiceSetting, termsOfService);

        using (correlation.Begin(StartupCorrelationId))
        {
            audit.Write(AuditEvents.ServiceStartedEvent(
                AuditEnvelope.ForService(correlation.Current),
                Version,
                Platform,
                Summarize(configuration),
                servable));
        }
    }

    private void RecordStopping()
    {
        using (correlation.Begin(ShutdownCorrelationId))
        {
            audit.Write(AuditEvents.ServiceStoppedEvent(AuditEnvelope.ForService(correlation.Current)));
        }
    }

    private static partial class Log
    {
        [LoggerMessage(Level = LogLevel.Information, Message = "{Setting} is in effect: {Url}.")]
        public static partial void TermsOfServiceInEffect(ILogger logger, string setting, string url);
    }
}
