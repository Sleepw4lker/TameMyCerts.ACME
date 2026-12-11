namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>The resource record types <c>dns-01</c> Validation asks for and reads.</summary>
public enum DnsRecordType
{
    /// <summary>An IPv4 address: how a name server found by name is reached.</summary>
    A,

    /// <summary>An IPv6 address: how a name server found by name is reached.</summary>
    Aaaa,

    /// <summary>An alias: how <c>_acme-challenge</c> is delegated to another zone.</summary>
    Cname,

    /// <summary>A name server: which servers are authoritative for the zone.</summary>
    Ns,

    /// <summary>Text: where the <c>dns-01</c> record itself is published.</summary>
    Txt,
}
