using System.Diagnostics.CodeAnalysis;
using System.Security.Principal;
using TameMyCerts.Acme.DirectoryServices.Ports;

namespace TameMyCerts.Acme.DirectoryServices;

/// <summary>
/// The process token of the identity the ACME Server runs as — the Application Pool Identity, a
/// gMSA or a domain user (ADR 0013).
/// </summary>
/// <remarks>
/// <para>
/// Read once: a token's group membership is fixed for the life of the logon session, and a
/// membership change takes effect only when the application pool recycles anyway.
/// </para>
/// <para>
/// <see cref="WindowsIdentity.Groups"/> returns only enabled groups, so a deny-only group SID is
/// not in the set. MS-ADTS lets such a SID match deny entries only; leaving it out can therefore
/// miss a deny aimed at it, never grant through it. A restricted token is not one a service
/// account runs under, so the port stays a plain set of SIDs rather than carrying attributes.
/// </para>
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public sealed class WindowsEnrollmentIdentityToken : IEnrollmentIdentityToken
{
    private readonly Lazy<IReadOnlySet<SecurityIdentifier>> _securityIdentifiers = new(Read);

    /// <inheritdoc/>
    public IReadOnlySet<SecurityIdentifier> SecurityIdentifiers => _securityIdentifiers.Value;

    private static HashSet<SecurityIdentifier> Read()
    {
        using var identity = WindowsIdentity.GetCurrent();

        HashSet<SecurityIdentifier> securityIdentifiers = [];

        if (identity.User is not null)
        {
            securityIdentifiers.Add(identity.User);
        }

        foreach (SecurityIdentifier group in identity.Groups?.OfType<SecurityIdentifier>() ?? [])
        {
            securityIdentifiers.Add(group);
        }

        return securityIdentifiers;
    }
}
