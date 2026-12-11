namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>
/// One resource record as a name server answered it.
/// </summary>
/// <param name="Name">The owner name, as answered: possibly with a trailing dot, in any case.</param>
/// <param name="Type">The record type.</param>
/// <param name="Value">
/// The data: an address for <see cref="DnsRecordType.A"/> and <see cref="DnsRecordType.Aaaa"/>, a
/// host name for <see cref="DnsRecordType.Ns"/> and <see cref="DnsRecordType.Cname"/>, and the
/// character strings joined for <see cref="DnsRecordType.Txt"/>.
/// </param>
public sealed record DnsRecord(string Name, DnsRecordType Type, string Value);
