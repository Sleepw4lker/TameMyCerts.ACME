using System.Text.Json;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Server.Tests.Fakes;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// Sits in front of every client the harness hands out and fails the test that reads a problem
/// disclosing what a client must not be told (ADR 0086): a configuration string the faked
/// Certification Authority is addressed by, the text of an exception the fakes of the Certification
/// Authority, DNS, outbound HTTP or the TLS handshake throw, a request identifier the Certification
/// Authority handed out, or what only an exception carries: a stack frame, a .NET type name, SQL
/// Server's client or connection string, a file path. It also fails a problem whose own words say
/// "template" (ADR 0086). A problem is a problem document, and every <c>error</c> of an Order,
/// Authorization or Challenge, with its subproblems. It looks at every problem of every endpoint, so
/// the next leak is caught wherever it is made, not only where a test thought to look.
/// </summary>
/// <remarks>
/// The Certification Authority's name is not checked: a certificate's issuer names it, so telling
/// the client whose certificate it is discloses nothing. Nor is the denial message relayed with
/// <c>certificationAuthorityDenied</c>, which is relayed on purpose, even where it says "template".
/// </remarks>
public sealed partial class ProblemDisclosureGuard(AcmeServerHarness harness) : DelegatingHandler
{
    private const string ProblemMediaType = "application/problem+json";
    private const string ResourceMediaType = "application/json";

    private const string DeniedLead = "The Certification Authority denied the request: ";
    private const string DeniedPointer = " Your PKI administrators find the reason in the ACME Server's Diagnostic Log.";

    /// <summary>What only an exception, a database or a file system puts in words, whatever the words around it.</summary>
    private static readonly (string Name, Regex Pattern)[] s_leakMarkers =
    [
        ("a stack frame", StackFrame()),
        ("an exception's type and message", ExceptionLead()),
        ("SQL Server's client", SqlClient()),
        ("a .NET type name", SystemTypeName()),
        ("a path on a drive", DrivePath()),
        ("a UNC path", UncPath()),
        ("a connection string", ConnectionString()),
    ];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        HttpResponseMessage response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        string? mediaType = response.Content.Headers.ContentType?.MediaType;

        // A HEAD is answered without the body, so there is nothing to read.
        if (mediaType is ProblemMediaType or ResourceMediaType && request.Method != HttpMethod.Head)
        {
            // Buffered, so that the test reads the body after the guard has.
            await response.Content.LoadIntoBufferAsync(cancellationToken).ConfigureAwait(false);
            string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            string echoedPath = request.RequestUri?.AbsolutePath ?? string.Empty;

            using var document = JsonDocument.Parse(body);
            IEnumerable<JsonElement> problems = mediaType is ProblemMediaType
                ? [document.RootElement]
                : ErrorsIn(document.RootElement);

            foreach (JsonElement problem in problems)
            {
                Check(problem, echoedPath);
            }
        }

        return response;
    }

    /// <summary>
    /// Every <c>error</c> object a resource carries, wherever it sits: an Order's, and each
    /// Challenge's, on its own or inside its Authorization. Its subproblems are part of it.
    /// </summary>
    private static IEnumerable<JsonElement> ErrorsIn(JsonElement element)
    {
        if (element.ValueKind is JsonValueKind.Array)
        {
            return element.EnumerateArray().SelectMany(ErrorsIn);
        }

        if (element.ValueKind is JsonValueKind.Object)
        {
            return element.EnumerateObject().SelectMany(property =>
                property.NameEquals("error") && property.Value.ValueKind is JsonValueKind.Object
                    ? [property.Value]
                    : ErrorsIn(property.Value));
        }

        return [];
    }

    private void Check(JsonElement problem, string echoedPath)
    {
        var texts = new List<string>();
        Collect(problem, texts);

        // Our own words say "profile" (ADR 0086); "Certificate Template" is what the ACME Server and a
        // Certification Authority call it between them. Only the CA's own words pass through as they are.
        // What the client sent and the ACME Server echoes back, such as the path of a resource it does not have, is
        // not our wording.
        Assert.DoesNotContain(
            WithoutTheCertificationAuthoritysWords(problem, texts).Select(text => echoedPath.Length is 0 ? text : text.Replace(echoedPath, string.Empty, StringComparison.Ordinal)),
            text => text.Contains("template", StringComparison.OrdinalIgnoreCase));

        IEnumerable<string> forbiddenTexts = harness.CertificationAuthorityClient.TextsNotToDisclose
            .Concat(harness.DnsResolver.TextsNotToDisclose)
            .Concat(harness.OutboundHttpProbe.TextsNotToDisclose)
            .Concat(FakeTlsAlpnProbe.TextsNotToDisclose)
            .Where(text => !string.IsNullOrWhiteSpace(text));

        foreach (string forbidden in forbiddenTexts)
        {
            Assert.DoesNotContain(texts, text => text.Contains(forbidden, StringComparison.Ordinal));
        }

        foreach (int requestId in harness.CertificationAuthorityClient.RequestIdsHandedOut)
        {
            // Not inside a longer number: an identifier is four digits and a status or a count is not.
            // Nor inside a run of lowercase hex: a resource identifier in a URL a problem document
            // echoes is 32 random hex digits, and on some runs four of them are a request identifier
            // (#1020). Every resource identifier is caught by this one rule, wherever it is echoed,
            // and what it lets through, an identifier glued to a letter from a to f, is no wording
            // the ACME Server or a Certification Authority puts a request identifier in.
            Assert.DoesNotContain(texts, text => Regex.IsMatch(text, $"(?<![0-9a-f]){requestId}(?![0-9a-f])"));
        }

        foreach ((string name, Regex pattern) in s_leakMarkers)
        {
            Assert.False(
                texts.Any(text => pattern.IsMatch(text)),
                $"A problem a client reads carries {name}: {string.Join(" | ", texts.Where(text => pattern.IsMatch(text)))}");
        }
    }

    private static List<string> WithoutTheCertificationAuthoritysWords(JsonElement problem, List<string> texts)
    {
        if (problem.TryGetProperty("type", out JsonElement type)
            && type.GetString() == AcmeProblemTypes.CertificationAuthorityDenied
            && problem.TryGetProperty("detail", out JsonElement detail)
            && detail.GetString()!.StartsWith(DeniedLead, StringComparison.Ordinal))
        {
            string relayed = detail.GetString()!;
            int from = DeniedLead.Length;
            int to = relayed.EndsWith(DeniedPointer, StringComparison.Ordinal) ? relayed.Length - DeniedPointer.Length : relayed.Length;

            return [.. texts.Where(text => text != relayed), relayed[..from], relayed[to..]];
        }

        return texts;
    }

    private static void Collect(JsonElement element, List<string> texts)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                texts.Add(element.GetString()!);
                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    Collect(item, texts);
                }

                break;
            case JsonValueKind.Object:
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    Collect(property.Value, texts);
                }

                break;
        }
    }

    /// <summary>A line of a stack trace: indented, "at", a method and its parameter list.</summary>
    [GeneratedRegex(@"^\s+at \S+\(", RegexOptions.Multiline)]
    private static partial Regex StackFrame();

    /// <summary>What <c>Exception.ToString()</c> puts between an exception's type and its message.</summary>
    [GeneratedRegex("Exception:")]
    private static partial Regex ExceptionLead();

    [GeneratedRegex(@"Microsoft\.Data\.SqlClient")]
    private static partial Regex SqlClient();

    /// <summary>A type of the .NET libraries, such as <c>System.InvalidOperationException</c>.</summary>
    [GeneratedRegex(@"\bSystem\.[A-Z]")]
    private static partial Regex SystemTypeName();

    /// <summary>
    /// A path on a drive, such as <c>C:\ProgramData</c> or <c>D:/data</c>, and not the scheme of a
    /// URL: a one-letter scheme and its <c>//</c>, such as the <c>h://</c> a client sent and a
    /// problem echoes back, is no drive (#1178).
    /// </summary>
    [GeneratedRegex(@"(?<![A-Za-z0-9])[A-Za-z]:(?:\\|/(?!/))")]
    private static partial Regex DrivePath();

    /// <summary>A path on a share, such as <c>\\server\share</c>.</summary>
    [GeneratedRegex(@"\\\\[^\\\s]+\\")]
    private static partial Regex UncPath();

    /// <summary>A connection string's keywords, which SQL Server reads in any case.</summary>
    [GeneratedRegex(@"\b(Data Source|Server)\s*=", RegexOptions.IgnoreCase)]
    private static partial Regex ConnectionString();
}
