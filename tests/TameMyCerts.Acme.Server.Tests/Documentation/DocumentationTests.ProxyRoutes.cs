using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// The table of what a reverse proxy in front must forward is the ACME Server's own route table:
/// every path it answers with a handler of its own, with the methods it answers there, the
/// Readiness Endpoint left out, since a forwarded request is refused the report anyway.
/// </summary>
public sealed partial class DocumentationTests
{
    private const string PreparingTheEnvironment = "docs/operations/preparing-the-environment.md";

    /// <summary>A row of the forwarding table: the backticked path pattern and its methods.</summary>
    [GeneratedRegex(@"^\|\s*`(?<path>/[^`]*)`\s*\|\s*(?<methods>[A-Z, ]+?)\s*\|\s*$", RegexOptions.Multiline)]
    private static partial Regex ForwardedRouteRow();

    [Fact]
    public void The_reverse_proxy_table_lists_every_served_path_with_its_methods()
    {
        WorkingTree.RequireGuideSources();

        string text = File.ReadAllText(Path.Combine(WorkingTree.Root, PreparingTheEnvironment));
        int section = text.IndexOf("\n### Behind a reverse proxy", StringComparison.Ordinal);
        Assert.True(section >= 0, $"{PreparingTheEnvironment} has no section 'Behind a reverse proxy'.");
        int table = text.IndexOf("| Path | Methods |", section, StringComparison.Ordinal);
        Assert.True(table >= 0, $"{PreparingTheEnvironment} has no table '| Path | Methods |' under 'Behind a reverse proxy'.");
        int end = text.IndexOf("\n\n", table, StringComparison.Ordinal);

        var documented = ForwardedRouteRow().Matches(text[table..end])
            .ToDictionary(row => row.Groups["path"].Value, row => Methods(row.Groups["methods"].Value.Split(',')), StringComparer.Ordinal);
        Dictionary<string, string> served = ServedRoutes();
        List<string> faults = [];

        foreach ((string path, string methods) in served)
        {
            if (!documented.TryGetValue(path, out string? listed))
            {
                faults.Add($"{PreparingTheEnvironment}:{LineAt(text, table)}: the table has no row for `{path}` ({methods}).");
            }
            else if (listed != methods)
            {
                faults.Add($"{PreparingTheEnvironment}:{LineAt(text, table)}: gives `{path}` the methods {listed}, but the ACME Server answers {methods} there.");
            }
        }

        faults.AddRange(documented.Keys.Except(served.Keys).Select(path =>
            $"{PreparingTheEnvironment}:{LineAt(text, table)}: lists `{path}`, which the ACME Server does not serve, or which need not be forwarded."));

        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    /// <summary>
    /// Every route pattern with a handler of its own, and its methods. The refusals mapped beside
    /// them (the 405 of a method a path does not take, the fallback's 404) have no handler name in
    /// their display name and are left out, as is the Readiness Endpoint.
    /// </summary>
    private static Dictionary<string, string> ServedRoutes()
    {
        using AcmeServerHarness harness = new();
        using HttpClient client = harness.CreateClient();
        EndpointDataSource source = harness.Services.GetRequiredService<EndpointDataSource>();

        // The display name is the heuristic that tells a served endpoint from a refusal: one mapped
        // to a named handler reads 'HTTP: POST /acme/new-order => NewOrder', while the 405 of a
        // method a path does not take, mapped to a lambda, has no ' => ' at all.
        return source.Endpoints
            .OfType<RouteEndpoint>()
            .Where(endpoint => endpoint.DisplayName?.Contains(" => ", StringComparison.Ordinal) is true
                && endpoint.Metadata.GetMetadata<HttpMethodMetadata>() is not null
                && endpoint.RoutePattern.RawText != HealthEndpoints.ReadinessPattern)
            .GroupBy(endpoint => endpoint.RoutePattern.RawText!, StringComparer.Ordinal)
            .ToDictionary(
                group => group.Key,
                group => Methods(group.SelectMany(endpoint => endpoint.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods)),
                StringComparer.Ordinal);
    }

    private static string Methods(IEnumerable<string> methods) =>
        string.Join(", ", methods.Select(method => method.Trim()).Distinct().Order(StringComparer.Ordinal));
}
