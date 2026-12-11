namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>
/// The port onto the DNS domain the ACME Server's host is a member of: for a host joined to Active
/// Directory, the domain's DNS name, which every resolver the host is configured with can answer for.
/// </summary>
public interface IHostDomainName
{
    /// <summary>The host's DNS domain without a trailing dot, or null when it has none.</summary>
    string? DomainName { get; }
}
