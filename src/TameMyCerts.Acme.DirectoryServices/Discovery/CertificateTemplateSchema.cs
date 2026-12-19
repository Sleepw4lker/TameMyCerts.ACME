namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// What a Certificate Template's schema version decides: whether it can be served at all, and
/// which syntax its signature requirements are written in.
/// </summary>
internal static class CertificateTemplateSchema
{
    /// <summary>
    /// The schema version of a template whose <c>msPKI-Template-Schema-Version</c> the directory
    /// does not hold. The attribute arrived with version 2, so its absence is version 1 (ADR 0052).
    /// </summary>
    public const int Version1 = 1;

    /// <summary>The first schema version that writes <c>msPKI-RA-Application-Policies</c> as a property set.</summary>
    private const int FirstPropertySetVersion = 3;

    /// <summary>
    /// The version an attribute value means, treating anything the directory did not hold as
    /// version 1.
    /// </summary>
    // Stryker disable once Equality: at equality both branches give the same value
    public static int VersionOf(int attribute) => attribute < Version1 ? Version1 : attribute;

    /// <summary>
    /// Whether this template writes <c>msPKI-RA-Application-Policies</c> as a property set rather
    /// than as a plain list of object identifiers.
    /// </summary>
    /// <remarks>
    /// Version 3 always does. Version 4 does unless it asks for a legacy cryptographic service
    /// provider, which drops the attribute back to the older syntax — and, incidentally, is why a
    /// template chosen that way cannot carry private key permissions either.
    /// </remarks>
    public static bool WritesPropertySet(int schemaVersion, int privateKeyFlags) =>
        schemaVersion >= FirstPropertySetVersion
        && !UsesLegacyProvider(privateKeyFlags);

    /// <summary>Whether the template asks for a legacy cryptographic service provider rather than a key storage provider.</summary>
    public static bool UsesLegacyProvider(int privateKeyFlags) =>
        (privateKeyFlags & CertificateTemplateFlags.UseLegacyProvider) is not 0;
}
