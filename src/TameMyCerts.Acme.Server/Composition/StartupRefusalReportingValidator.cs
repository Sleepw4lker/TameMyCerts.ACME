using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Hosting;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>
/// The host's validation of every section at the start, which refuses the start on a section that
/// fails (ADR 0059), with the refusal written as Admin Event 6303 before it reaches the host: nothing
/// of the ACME Server's own runs after it to say so.
/// </summary>
public sealed class StartupRefusalReportingValidator(IStartupValidator inner, StartupRefusal startupRefusal) : IStartupValidator
{
    /// <inheritdoc/>
    /// <exception cref="OptionsValidationException">A section was refused.</exception>
    /// <exception cref="AggregateException">More than one section was refused.</exception>
    public void Validate()
    {
        try
        {
            inner.Validate();
        }
        catch (Exception exception)
        {
            startupRefusal.Report(StartupRefusalCause.SettingRefused, exception.Message);

            throw;
        }
    }
}
