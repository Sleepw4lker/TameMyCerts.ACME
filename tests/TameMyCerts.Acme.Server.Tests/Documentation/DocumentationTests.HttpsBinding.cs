using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// The HTTPS binding the User Guide has an administrator create refuses TLS 1.0 and 1.1 (RFC 8996,
/// ADR 0075): every binding command carries <c>DisableLegacyTLS</c>, none uses a cmdlet that cannot
/// set it, and where IIS cannot set it, on Windows Server 2019, the guide says the host-wide step is
/// required rather than optional.
/// </summary>
public sealed partial class DocumentationTests
{
    private const string HttpsBindingSection = "### After installing: the HTTPS binding";

    /// <summary>A command line that creates an HTTPS binding or puts a certificate on one.</summary>
    [GeneratedRegex(@"^\s*(?:New-IISSiteBinding\b.*-Protocol https\b.*|New-WebBinding\b.*-Protocol https\b.*|.*\.AddSslCertificate\(.*)$", RegexOptions.Multiline)]
    private static partial Regex HttpsBindingCommand();

    /// <summary>The bold sentence that makes the Schannel keys a required step on Windows Server 2019.</summary>
    [GeneratedRegex(@"\*\*On Windows Server 2019, [^*]*\bhost-wide is required\.\*\*")]
    private static partial Regex HostWideStepRequired();

    /// <summary>A heading of level two or three, where a section of the installation chapter ends.</summary>
    [GeneratedRegex(@"^#{2,3} ", RegexOptions.Multiline)]
    private static partial Regex SectionHeadingUpToLevelThree();

    [Fact]
    public void Every_HTTPS_binding_command_in_the_User_Guide_disables_legacy_TLS()
    {
        WorkingTree.RequireGuideSources();

        List<string> faults = [];
        int commands = 0;

        foreach (string document in GuidePages())
        {
            string text = File.ReadAllText(document);

            foreach (Match command in HttpsBindingCommand().Matches(text))
            {
                commands++;
                string where = $"{Relative(document)}:{LineAt(text, command.Index)}";

                if (!command.Value.TrimStart().StartsWith("New-IISSiteBinding", StringComparison.Ordinal))
                {
                    faults.Add($"{where}: binds HTTPS with a command that cannot set Disable Legacy TLS: {command.Value.Trim()}");
                }
                else if (!command.Value.Contains("-SslFlag 'Sni, DisableLegacyTLS'", StringComparison.Ordinal))
                {
                    faults.Add($"{where}: creates the HTTPS binding without -SslFlag 'Sni, DisableLegacyTLS': {command.Value.Trim()}");
                }
            }
        }

        Assert.True(commands >= 2, $"Only {commands} HTTPS binding commands were found in the User Guide.");
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    [Fact]
    public void The_installation_chapter_creates_the_HTTPS_binding_with_Disable_Legacy_TLS_and_shows_how_to_check_it()
    {
        WorkingTree.RequireGuideSources();

        string section = InstallationSection(HttpsBindingSection);

        Assert.Contains("-SslFlag 'Sni, DisableLegacyTLS'", section, StringComparison.Ordinal);
        Assert.Contains("netsh http show sslcert hostnameport=acme.contoso.com:443", section, StringComparison.Ordinal);
        Assert.Contains("`Disable Legacy TLS Versions` as `Set`", section, StringComparison.Ordinal);
    }

    [Fact]
    public void The_installation_chapter_states_the_host_wide_step_as_required_on_Windows_Server_2019()
    {
        WorkingTree.RequireGuideSources();

        string section = InstallationSection(HttpsBindingSection);
        Match required = HostWideStepRequired().Match(section);

        Assert.True(required.Success, $"{InstallationGuide}: *{HttpsBindingSection[4..]}* no longer says, in bold, that the host-wide step is required on Windows Server 2019.");

        string paragraph = Whitespace().Replace(section[required.Index..section.IndexOf("\n\n", required.Index, StringComparison.Ordinal)], " ");
        Assert.Contains("Schannel `Server`", paragraph, StringComparison.Ordinal);
        Assert.Contains("`security.md`, *The HTTPS binding and", paragraph, StringComparison.Ordinal);
    }

    /// <summary>The installation chapter's section under <paramref name="heading"/>, up to the next heading of its level or above.</summary>
    private static string InstallationSection(string heading)
    {
        string text = File.ReadAllText(Path.Combine(WorkingTree.Root, InstallationGuide));
        int start = text.IndexOf(heading + "\n", StringComparison.Ordinal);

        Assert.True(start >= 0, $"{InstallationGuide} has no heading '{heading}'.");

        int next = SectionHeadingUpToLevelThree().Match(text[(start + heading.Length)..]) is { Success: true } match
            ? start + heading.Length + match.Index
            : text.Length;

        return text[start..next];
    }
}
