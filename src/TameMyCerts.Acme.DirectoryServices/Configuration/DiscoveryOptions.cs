namespace TameMyCerts.Acme.DirectoryServices.Configuration;

/// <summary>How Active Directory discovery runs.</summary>
/// <remarks>
/// There is nothing here to say what is served: every Certificate Template the Enrollment Identity
/// may enroll from, on every Certification Authority that publishes it, is served once it is
/// Servable. The controls are the Enroll permission on the template and on the Certification
/// Authority, where an AD CS administrator already looks for them (ADR 0050, ADR 0061).
/// </remarks>
public sealed class DiscoveryOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Acme:Discovery";

    /// <summary>How long a discovered view is served before Active Directory is read again.</summary>
    public TimeSpan RefreshInterval { get; set; } = TimeSpan.FromMinutes(5);
}
