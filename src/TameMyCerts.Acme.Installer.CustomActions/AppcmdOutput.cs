namespace TameMyCerts.Acme.Installer.CustomActions;

/// <summary>What one run of <c>appcmd.exe</c> ended with.</summary>
public sealed class AppcmdOutput
{
    /// <summary>Records a run of appcmd.</summary>
    /// <param name="exitCode">Its exit code: 0 when it did what it was asked.</param>
    /// <param name="text">What it printed, its errors included.</param>
    public AppcmdOutput(int exitCode, string text)
    {
        ExitCode = exitCode;
        Text = text;
    }

    /// <summary>The exit code: 0 when appcmd did what it was asked.</summary>
    public int ExitCode { get; }

    /// <summary>What appcmd printed, its errors included.</summary>
    public string Text { get; }
}
