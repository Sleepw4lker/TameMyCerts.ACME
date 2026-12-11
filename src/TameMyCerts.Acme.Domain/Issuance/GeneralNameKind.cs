namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>The kinds of <see cref="GeneralName"/> an Identifier can be, and every other kind as one.</summary>
public enum GeneralNameKind
{
    /// <summary>A <c>dNSName</c>, tag [2].</summary>
    DnsName,

    /// <summary>An <c>iPAddress</c>, tag [7].</summary>
    IpAddress,

    /// <summary>Any other kind: a user principal name, an e-mail address, a URI, a directory name.</summary>
    Other,
}
