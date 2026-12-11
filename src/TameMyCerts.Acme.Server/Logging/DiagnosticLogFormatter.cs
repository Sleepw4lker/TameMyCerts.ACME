using System.Globalization;
using Serilog.Events;
using Serilog.Formatting;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Server.Logging;

/// <summary>
/// One entry per line, fields in a fixed order — timestamp, level, correlation identifier,
/// category, message — with ISO 8601 timestamps in UTC. Anything that spans lines is indented,
/// so that a line-oriented tool tells a continuation from an entry, and anything that would not be
/// shown as itself is written as a visible escape (<see cref="UntrustedText.Neutralise"/>).
/// </summary>
/// <remarks>
/// No machine name: the files are per node, forwarded Audit Events carry the Event Log's own
/// computer field, and a shipper stamps the host.
/// </remarks>
public sealed class DiagnosticLogFormatter : ITextFormatter
{
    /// <summary>What every line of an entry after its first begins with.</summary>
    public const string ContinuationIndent = "    ";

    private const string TimestampFormat = "yyyy-MM-dd'T'HH:mm:ss.fff'Z'";

    /// <summary>Every line terminator, CRLF first so that it counts as one break rather than two.</summary>
    private static readonly string[] s_lineTerminators = ["\r\n", "\r", "\n", "\u0085", "\u2028", "\u2029"];

    /// <summary>Writes the event as one entry, its exception, if any, on the indented lines after it.</summary>
    public void Format(LogEvent logEvent, TextWriter output)
    {
        output.Write(logEvent.Timestamp.ToUniversalTime().ToString(TimestampFormat, CultureInfo.InvariantCulture));
        output.Write(' ');
        output.Write(Abbreviate(logEvent.Level));
        output.Write(' ');
        output.Write(Property(logEvent, CorrelationContext.PropertyName) ?? CorrelationContext.None);
        output.Write(' ');
        output.Write(Property(logEvent, "SourceContext") ?? "-");
        output.Write(' ');
        output.Write(Indent(logEvent.RenderMessage(CultureInfo.InvariantCulture)));

        if (logEvent.Exception is Exception exception)
        {
            output.Write(Environment.NewLine);
            output.Write(ContinuationIndent);
            output.Write(Indent(exception.ToString()));
        }

        output.Write(Environment.NewLine);
    }

    /// <summary>Three letters, the way Serilog's own <c>u3</c> spells them.</summary>
    public static string Abbreviate(LogEventLevel level) => level switch
    {
        LogEventLevel.Verbose => "VRB",
        LogEventLevel.Debug => "DBG",
        LogEventLevel.Information => "INF",
        LogEventLevel.Warning => "WRN",
        LogEventLevel.Error => "ERR",
        _ => "FTL",
    };

    /// <summary>
    /// Every line after the first indented, with the line breaks made uniform. Any line terminator
    /// counts, a bare carriage return included, so that text a client sent cannot start a line that
    /// looks like an entry of its own. Within each line, every other control, separator and format
    /// character is written as a visible escape, so that text a client sent cannot rewrite, hide or
    /// reorder what a terminal shows.
    /// </summary>
    public static string Indent(string text) =>
        string.Join(
            Environment.NewLine + ContinuationIndent,
            text.Split(s_lineTerminators, StringSplitOptions.None).Select(UntrustedText.Neutralise));

    private static string? Property(LogEvent logEvent, string name) =>
        logEvent.Properties.TryGetValue(name, out LogEventPropertyValue? value) && value is ScalarValue { Value: not null } scalar
            ? UntrustedText.Neutralise(Convert.ToString(scalar.Value, CultureInfo.InvariantCulture)!)
            : null;
}
