using System.Diagnostics;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// Runs <c>Install-AcmeServer.cmd</c> itself in <c>cmd.exe</c>, with <c>SystemRoot</c> pointed at a
/// folder whose <c>System32</c> holds stubs of <c>whoami.exe</c>, <c>reg.exe</c> and
/// <c>msiexec.exe</c> and a copy of the real <c>findstr.exe</c>. The template calls every program by
/// <c>%SystemRoot%\System32</c>, so it reaches the stubs, and each stub records the command line it
/// was started with, exactly as <c>GetCommandLineW</c> hands it over. That is what the real msiexec
/// would see; the real one is never run, because it waits on elevation.
/// </summary>
public sealed class InstallTemplateRunTests : IDisposable
{
    private const string Template = "src/TameMyCerts.Acme.Installer/Install-AcmeServer.cmd";
    private const string PackageName = "TameMyCerts.Acme.Server-1.2.3.msi";

    private const string ElevatedGroups = """
        Mandatory Label\High Mandatory Level                          Label            S-1-16-12288
        """;

    /// <summary>What <c>whoami /groups</c> shows for LocalSystem, which software distribution runs as.</summary>
    private const string SystemGroups = """
        Mandatory Label\System Mandatory Level                        Label            S-1-16-16384
        """;

    private const string UnelevatedGroups = """
        Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
        """;

    /// <summary>
    /// The stub, built with the .NET Framework's compiler, which every Windows carries: a Framework
    /// executable runs under any file name, which an application host of .NET does not. That
    /// <c>csc.exe</c> is part of the operating system, not a tool installed on the runner.
    /// </summary>
    private const string StubSource = """
        using System;
        using System.IO;
        using System.Reflection;
        using System.Runtime.InteropServices;

        static class Stub
        {
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
            static extern IntPtr GetCommandLineW();

            static int Main()
            {
                string path = Assembly.GetEntryAssembly().Location;
                string name = Path.GetFileNameWithoutExtension(path).ToUpperInvariant();
                File.AppendAllText(path + ".calls", Marshal.PtrToStringUni(GetCommandLineW()) + Environment.NewLine);
                string output = Environment.GetEnvironmentVariable("STUB_" + name + "_OUTPUT");
                if (output != null) { Console.WriteLine(output); }
                string exit = Environment.GetEnvironmentVariable("STUB_" + name + "_EXIT");
                return exit == null ? 0 : int.Parse(exit);
            }
        }
        """;

    private static readonly Lazy<string> s_stub = new(BuildStub);

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "tmc-acme-template-" + Guid.NewGuid().ToString("N"));
    private readonly string _system32;
    private readonly string _folder;

    public InstallTemplateRunTests()
    {
        _system32 = Path.Combine(_directory, "root", "System32");
        _folder = Path.Combine(_directory, "release folder");
        Directory.CreateDirectory(_system32);
        Directory.CreateDirectory(_folder);

        foreach (string program in new[] { "whoami", "reg", "msiexec" })
        {
            File.Copy(s_stub.Value, Path.Combine(_system32, program + ".exe"));
        }

        File.Copy(Path.Combine(Environment.SystemDirectory, "findstr.exe"), Path.Combine(_system32, "findstr.exe"));
        File.Copy(Path.Combine(WorkingTree.Root, Template), Path.Combine(_folder, "Install-AcmeServer.cmd"));
        File.WriteAllText(Path.Combine(_folder, PackageName), "not a package");
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string Package => Path.Combine(_folder, PackageName);

    private string Log => Path.Combine(_folder, "install.log");

    private sealed record Run(int ExitCode, string Output);

    /// <summary>
    /// Runs the template. Unless <paramref name="answerPause"/> is false, its input is closed, which
    /// answers <c>pause</c> at once; left open, as under software distribution where nobody can
    /// answer, a <c>pause</c> waits until the run is given up.
    /// </summary>
    private Run RunTemplate(string groups, bool installed, bool answerPause = true)
    {
        ProcessStartInfo start = new(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add("/d");
        start.ArgumentList.Add("/c");
        start.ArgumentList.Add(Path.Combine(_folder, "Install-AcmeServer.cmd"));
        start.Environment["SystemRoot"] = Path.Combine(_directory, "root");
        start.Environment["STUB_WHOAMI_OUTPUT"] = groups;
        start.Environment["STUB_REG_EXIT"] = installed ? "0" : "1";
        start.Environment["STUB_MSIEXEC_EXIT"] = "1603";

        using Process process = Process.Start(start) ?? throw new InvalidOperationException("cmd.exe did not start.");

        if (answerPause)
        {
            process.StandardInput.Close();
        }

        Task<string> error = process.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        Task<string> output = process.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        if (!process.WaitForExit(TimeSpan.FromMinutes(1)))
        {
            process.Kill(entireProcessTree: true);
            Assert.Fail("The template did not finish: it waited for an answer nobody gives.");
        }

        return new Run(process.ExitCode, output.Result + error.Result);
    }

    /// <summary>The command lines the stub of a program was started with, its own path left out.</summary>
    private string[] Calls(string program)
    {
        string calls = Path.Combine(_system32, program + ".exe.calls");
        string self = $"\"{Path.Combine(_system32, program + ".exe")}\"";

        return File.Exists(calls)
            ? [.. File.ReadAllLines(calls).Select(line => line.StartsWith(self, StringComparison.Ordinal) ? line[self.Length..].Trim() : line)]
            : [];
    }

    private static string BuildStub()
    {
        string compiler = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe");
        string directory = Path.Combine(AppContext.BaseDirectory, "install-template-stub");
        Directory.CreateDirectory(directory);
        // Not a .cs file, so that the formatting check of the working tree passes it by.
        string source = Path.Combine(directory, "stub.source");
        string stub = Path.Combine(directory, "stub.exe");
        File.WriteAllText(source, StubSource);

        ProcessStartInfo start = new(compiler)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
        };
        start.ArgumentList.Add("-nologo");
        start.ArgumentList.Add("-out:" + stub);
        start.ArgumentList.Add(source);

        using Process process = Process.Start(start) ?? throw new InvalidOperationException("csc.exe did not start.");
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();

        return process.ExitCode == 0
            ? stub
            : throw new InvalidOperationException($"The stub did not compile: {output}");
    }

    [Fact]
    public void An_unelevated_run_is_refused_before_anything_else_is_asked()
    {
        Run run = RunTemplate(UnelevatedGroups, installed: false);

        Assert.Equal(1, run.ExitCode);
        Assert.Contains("This file has to run as an administrator", run.Output, StringComparison.Ordinal);
        Assert.Equal(["/groups", "/groups"], Calls("whoami"));
        Assert.Empty(Calls("reg"));
        Assert.Empty(Calls("msiexec"));
    }

    [Fact]
    public void A_run_as_LocalSystem_installs_with_every_value_without_a_user_interface_or_a_restart()
    {
        // Software distribution and a scheduled task run as LocalSystem, whose token carries the
        // System Mandatory Level and not the High one. Nobody sees a message box there, and nobody
        // answers pause, so the input is left open: a pause would hold the run until it is given up.
        Run run = RunTemplate(SystemGroups, installed: false, answerPause: false);

        Assert.Equal(1603, run.ExitCode);
        Assert.DoesNotContain("This file has to run as an administrator", run.Output, StringComparison.Ordinal);
        Assert.Equal(["/groups", "/groups"], Calls("whoami"));
        string call = Assert.Single(Calls("msiexec"));
        Assert.StartsWith($"/i \"{Package}\" ", call, StringComparison.Ordinal);
        Assert.Contains("DEDICATEDHOST=\"1\"", call, StringComparison.Ordinal);
        Assert.EndsWith($" /l*v \"{Log}\" /qn /norestart", call, StringComparison.Ordinal);
        Assert.Contains("msiexec ended with exit code 1603", run.Output, StringComparison.Ordinal);
    }

    [Fact]
    public void A_run_as_LocalSystem_upgrades_without_a_user_interface_or_a_restart()
    {
        Run run = RunTemplate(SystemGroups, installed: true, answerPause: false);

        Assert.Equal(1603, run.ExitCode);
        Assert.Equal([$"/i \"{Package}\" /l*v \"{Log}\" /qn /norestart"], Calls("msiexec"));
    }

    [Fact]
    public void A_refusal_under_LocalSystem_does_not_wait_either()
    {
        File.Delete(Package);

        Run run = RunTemplate(SystemGroups, installed: false, answerPause: false);

        Assert.Equal(1, run.ExitCode);
        Assert.Contains("No TameMyCerts.Acme.Server*.msi was found", run.Output, StringComparison.Ordinal);
        Assert.Empty(Calls("msiexec"));
    }

    [Fact]
    public void An_elevated_administrator_is_asked_only_once_and_keeps_the_user_interface()
    {
        // The administrator's run is the common one, so it costs one question of the token, and
        // msiexec shows its progress and its refusals as it always has.
        RunTemplate(ElevatedGroups, installed: false);

        Assert.Equal(["/groups"], Calls("whoami"));
        Assert.DoesNotContain("/qn", Assert.Single(Calls("msiexec")), StringComparison.Ordinal);
    }

    [Fact]
    public void A_first_installation_passes_every_value_of_the_template()
    {
        Run run = RunTemplate(ElevatedGroups, installed: false);

        Assert.Equal(1603, run.ExitCode);
        Assert.Equal(["query \"HKLM\\SOFTWARE\\TameMyCerts\\ACME Server\" /reg:64"], Calls("reg"));
        string call = Assert.Single(Calls("msiexec"));
        Assert.StartsWith($"/i \"{Package}\" ", call, StringComparison.Ordinal);
        Assert.Contains(
            "CONNECTIONSTRING=\"Server=.\\SQLEXPRESS;Database=TameMyCertsAcme;Integrated Security=true;Encrypt=false\"",
            call,
            StringComparison.Ordinal);
        Assert.Contains("DEDICATEDHOST=\"1\"", call, StringComparison.Ordinal);
        Assert.EndsWith($" /l*v \"{Log}\"", call, StringComparison.Ordinal);
        Assert.DoesNotContain("An existing installation was found", run.Output, StringComparison.Ordinal);
        Assert.Contains("msiexec ended with exit code 1603", run.Output, StringComparison.Ordinal);
    }

    [Fact]
    public void An_existing_installation_is_upgraded_without_any_property()
    {
        Run run = RunTemplate(ElevatedGroups, installed: true);

        Assert.Equal(1603, run.ExitCode);
        Assert.Contains(
            "An existing installation was found; it is upgraded with the values it was installed with, and the values in this file are not used.",
            run.Output,
            StringComparison.Ordinal);
        Assert.Equal([$"/i \"{Package}\" /l*v \"{Log}\""], Calls("msiexec"));
        Assert.Contains("msiexec ended with exit code 1603", run.Output, StringComparison.Ordinal);
    }
}
