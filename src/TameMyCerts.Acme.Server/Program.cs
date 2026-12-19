using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Endpoints;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Hosting;
using TameMyCerts.Acme.Server.Logging;
using TameMyCerts.Acme.Server.Middleware;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

// ADR 0059: a settings file that is missing, cannot be read or is not valid JSON on a reload keeps
// the file's last good reading in force and is reported, rather than emptying the file's layer.
builder.Configuration.KeepLastGoodSettingsFiles();

// ADR 0009: the Diagnostic Log is the verbose narrative, kept in rolling files and never the system
// of record. Audit Events go to the Windows Event Log through a port of their own.
builder.Logging.AddDiagnosticLog(builder.Configuration);

builder.Services.AddAcmeServer(builder.Configuration);

// ADR 0075: HTTPS responses carry Strict-Transport-Security for one year, with neither
// includeSubDomains (the ACME Server's host name owns no other host under its parent domain) nor
// preload (a private-network service has no place on the browsers' list). The default excluded
// hosts (localhost, 127.0.0.1, [::1]) stay: only a caller on the host itself names them, and the
// tests address the in-memory host by a name that is not excluded, so they still see the header.
builder.Services.AddHsts(options =>
{
    options.MaxAge = TimeSpan.FromDays(365);
    options.IncludeSubDomains = false;
    options.Preload = false;
});

WebApplication app = builder.Build();

DiagnosticLogging.BindHealth(app.Services);
SettingsFiles.ReportReloads(app.Services);

// Correlation comes first, so that everything below it — a rate-limited rejection included — is
// tied to the request. The trace sits under it and above everything else, so that what it shows
// is what the client sent and got, the answer to an unhandled failure included, which is why the
// handler sits just below it. The HTTPS check sits right under correlation, ahead of the trace, so
// that a request sent in clear is refused before anything records or acts on it (ADR 0075). There is no nonce middleware: a nonce is issued by newNonce and
// by the JWS reader, where it is known whether the response should carry one (ADR 0065).
app.UseMiddleware<CorrelationMiddleware>();
// The Client Address is worked out right under correlation, from X-Forwarded-For only when the
// connection comes from a Trusted Proxy, so that everything below that names the caller, the HTTPS
// refusal included, names the same address (ADR 0070).
app.UseMiddleware<TrustedProxyMiddleware>();
// The security headers of every response are set as the response starts, from right under
// correlation, so the HTTPS refusal and the answer to an unhandled failure carry them too.
app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseMiddleware<HttpsOnlyMiddleware>();
// HSTS sits under the HTTPS check, so only a request that arrived over TLS reaches it: the refusal
// in clear carries none, which a browser would ignore over HTTP anyway (RFC 6797 section 7.2).
app.UseHsts();
// The TLS version check sits under HSTS, so it sees only requests that arrived over TLS and its
// refusal, an HTTPS response, carries the header like every other; it is ahead of the trace for the
// same reason as the HTTPS check (ADR 0075).
app.UseMiddleware<TlsVersionMiddleware>();
app.UseMiddleware<ProtocolTraceMiddleware>();
// A HEAD's body is dropped under the trace, so the trace shows the empty body the client got, and
// above the failure handler, so the answer to an unhandled failure loses its body too.
app.UseMiddleware<HeadResponseMiddleware>();
app.UseMiddleware<UnhandledFailureMiddleware>();
app.UseMiddleware<IndexLinkMiddleware>();

app.MapHealthEndpoints();
app.MapAcmeEndpoints();

// A schema mismatch found after the start stops the host, and then ends the process the way the
// startup refusal does, with the same exception, so that the Event Log carries the same entry and
// the next start meets the refusal itself (ADR 0029).
DatabaseSchemaCheck schema = app.Services.GetRequiredService<DatabaseSchemaCheck>();

app.Run();

// Stryker disable once Statement: not killable in the fast suite: the test host runs the entry point on a thread of its own and drops what it throws once the host has been built; DatabaseSchemaCheckTests hold ThrowIfRefused itself
schema.ThrowIfRefused();

/// <summary>Names the entry point assembly so the test host can boot the real application.</summary>
public partial class Program;
