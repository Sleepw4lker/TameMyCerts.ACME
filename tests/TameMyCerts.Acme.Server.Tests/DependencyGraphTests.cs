using System.Reflection;
using System.Xml.Linq;
using TameMyCerts.Acme.CertificationAuthority;
using TameMyCerts.Acme.Deployment;
using TameMyCerts.Acme.DirectoryServices;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests;

/// <summary>
/// The direction of the dependencies between the product projects, pinned rather than kept by
/// discipline: Domain depends on nothing of ours, the adapters depend only on Domain, and the ACME
/// Server and the deployment tool sit on top.
/// </summary>
/// <remarks>
/// Every edge is checked twice. The project file says what a project may use; the compiled
/// assembly says what it does use, and the compiler records a reference only for an assembly whose
/// types the code touches. So an unused <c>ProjectReference</c> or <c>PackageReference</c> shows up
/// only in the project file, and a type reached through another project's references (a transitive
/// edge no project file declares) shows up only in the assembly. Adding an edge means changing this
/// test, in a diff a reviewer sees.
/// </remarks>
public sealed class DependencyGraphTests
{
    private const string ProductPrefix = "TameMyCerts.Acme.";

    private static readonly Dictionary<string, Assembly> s_assemblies = new()
    {
        ["Domain"] = typeof(Account).Assembly,
        ["CertificationAuthority"] = typeof(CertificationAuthorityClient).Assembly,
        ["DirectoryServices"] = typeof(LdapActiveDirectoryReader).Assembly,
        ["Persistence"] = typeof(AcmeDbContext).Assembly,
        ["Validation"] = typeof(ValidationPool).Assembly,
        ["Server"] = typeof(Program).Assembly,
        ["Deployment"] = typeof(DeploymentRunner).Assembly,
    };

    private static readonly Dictionary<string, string[]> s_allowedProjects = new()
    {
        // The core: it knows no adapter, no host and no storage.
        ["Domain"] = [],

        // The adapters implement Domain ports and know nothing of each other.
        ["CertificationAuthority"] = ["Domain"],
        ["DirectoryServices"] = ["Domain"],
        ["Persistence"] = ["Domain"],

        // Permanent and sanctioned, not an exception awaiting removal: the Validation engine is an
        // assembly of its own (ADR 0005), and the narrow stores it reads and writes through are the
        // abstraction over the database (ADR 0006), so it depends on Persistence directly.
        ["Validation"] = ["Domain", "Persistence"],

        // The composition root wires every adapter to the Domain ports.
        ["Server"] = ["CertificationAuthority", "DirectoryServices", "Domain", "Persistence", "Validation"],

        // The deployment tool creates and migrates the database, and states a new settings file's
        // Challenge Offer in Validation's own key and challenge type names.
        ["Deployment"] = ["Persistence", "Validation"],
    };

    // What Domain must never depend on, as name prefixes: storage, the web host, the directory.
    private static readonly string[] s_infrastructurePrefixes =
    [
        "Microsoft.EntityFrameworkCore",
        "Microsoft.AspNetCore",
        "System.DirectoryServices",
        "Microsoft.Data.SqlClient",
    ];

    public static TheoryData<string> Projects => [.. s_allowedProjects.Keys];

    [Theory]
    [MemberData(nameof(Projects))]
    public void A_product_project_declares_only_its_allowed_project_references(string project)
    {
        IEnumerable<string> declared = ProjectFile(project)
            .Descendants("ProjectReference")
            .Select(reference => Path.GetFileNameWithoutExtension(reference.Attribute("Include")!.Value))
            .Select(name => name[ProductPrefix.Length..]);

        Assert.Equal(s_allowedProjects[project].Order(StringComparer.Ordinal), declared.Order(StringComparer.Ordinal));
    }

    [Theory]
    [MemberData(nameof(Projects))]
    public void A_product_assembly_references_only_its_allowed_product_assemblies(string project)
    {
        IEnumerable<string> referenced = ReferencedAssemblies(project)
            .Where(name => name.StartsWith(ProductPrefix, StringComparison.Ordinal))
            .Select(name => name[ProductPrefix.Length..]);

        Assert.Equal(s_allowedProjects[project].Order(StringComparer.Ordinal), referenced.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Domain_depends_on_no_storage_web_host_or_directory_library()
    {
        IEnumerable<string> packages = ProjectFile("Domain")
            .Descendants("PackageReference")
            .Select(reference => reference.Attribute("Include")!.Value);

        IEnumerable<string> infrastructure = packages
            .Concat(ReferencedAssemblies("Domain"))
            .Where(name => s_infrastructurePrefixes.Any(prefix => name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)));

        Assert.Empty(infrastructure);
    }

    [Fact]
    public void The_ACME_Server_leaves_the_SQL_Server_provider_to_Persistence()
    {
        // Persistence registers the provider and classifies its failures; the ACME Server reaches
        // the database only through it. The package still flows into the ACME Server's output
        // through Persistence, so neither a reference of its own nor code using it is needed there.
        const string provider = "Microsoft.EntityFrameworkCore.SqlServer";

        IEnumerable<string> packages = ProjectFile("Server")
            .Descendants("PackageReference")
            .Select(reference => reference.Attribute("Include")!.Value);

        Assert.DoesNotContain(provider, packages);
        Assert.DoesNotContain(provider, ReferencedAssemblies("Server"));
    }

    [Fact]
    public void The_CA_disposition_codes_stay_inside_the_CA_adapter()
    {
        // The audit event carries the one disposition code it needs from Domain; the full
        // CR_DISP_* list is how the adapter reads ICertRequest::Submit, and nothing else uses it.
        Type disposition = s_assemblies["CertificationAuthority"]
            .GetType("TameMyCerts.Acme.CertificationAuthority.RequestDisposition", throwOnError: true)!;

        Assert.False(disposition.IsPublic);
    }

    private static IEnumerable<string> ReferencedAssemblies(string project) =>
        s_assemblies[project].GetReferencedAssemblies().Select(reference => reference.Name!);

    private static XDocument ProjectFile(string project)
    {
        string name = ProductPrefix + project;

        return XDocument.Load(Path.Combine(WorkingTree.Root, "src", name, name + ".csproj"));
    }
}
