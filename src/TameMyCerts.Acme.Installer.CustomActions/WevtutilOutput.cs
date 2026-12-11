namespace TameMyCerts.Acme.Installer.CustomActions;

/// <summary>What one run of <c>wevtutil.exe</c> ended with.</summary>
public sealed class WevtutilOutput
{
    /// <summary>Records a run of wevtutil.</summary>
    /// <param name="exitCode">Its exit code: 0 when it did what it was asked.</param>
    /// <param name="text">What it printed, its errors included.</param>
    public WevtutilOutput(int exitCode, string text)
    {
        ExitCode = exitCode;
        Text = text;
    }

    /// <summary>The exit code: 0 when wevtutil did what it was asked.</summary>
    public int ExitCode { get; }

    /// <summary>What wevtutil printed, its errors included.</summary>
    public string Text { get; }
}
