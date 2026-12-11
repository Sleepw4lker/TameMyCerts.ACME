using System.Diagnostics.CodeAnalysis;

namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// The outcome of looking a profile name up: the Servable Certificate Template it names, the
/// template it names and the single defect that stops it being served, or nothing at all.
/// </summary>
public sealed record ProfileResolution
{
    private ProfileResolution(CertificateTemplate? template, ServabilityDefect? defect)
    {
        Template = template;
        Defect = defect;
    }

    /// <summary>The Certificate Template the name resolved to, as the catalog holds it now. Null when the name is unknown.</summary>
    public CertificateTemplate? Template { get; }

    /// <summary>What stops the template being served. Null when it is Servable, and when the name is unknown.</summary>
    public ServabilityDefect? Defect { get; }

    /// <summary>Whether the name resolved to a Servable Certificate Template.</summary>
    [MemberNotNullWhen(true, nameof(Template))]
    public bool IsServable => Template is not null && Defect is null;

    /// <summary>Whether the name resolved to a Certificate Template at all, Servable or not.</summary>
    [MemberNotNullWhen(true, nameof(Template))]
    public bool IsKnown => Template is not null;

    /// <summary>A name that is a Servable Certificate Template.</summary>
    public static ProfileResolution Servable(CertificateTemplate template) => new(template, null);

    /// <summary>A name that is a Certificate Template the catalog holds but cannot serve, for the one reason given.</summary>
    public static ProfileResolution NotServable(CertificateTemplate template, ServabilityDefect defect) => new(template, defect);

    /// <summary>A name no Certificate Template in the catalog carries.</summary>
    public static ProfileResolution Unknown { get; } = new(null, null);
}
