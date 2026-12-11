namespace TameMyCerts.Acme.Server.Tests.Logging;

/// <summary>
/// Tests that bind, write to or disable Serilog's <c>SelfLog</c>. It is one static for the whole
/// process, and every test that starts the ACME Server rebinds it in <c>Program.cs</c>, so a test
/// that asserts on where a self-log line went cannot share the process with tests running in
/// parallel. xUnit runs a collection that disables parallelization on its own, after the rest.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class SerilogSelfLogGroup
{
    public const string Name = "Serilog SelfLog";
}
