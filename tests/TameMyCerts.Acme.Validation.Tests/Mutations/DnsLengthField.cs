namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>One length field of a DNS message: where it is, how many octets it takes, what it is and what it holds.</summary>
/// <param name="Offset">Its first octet's position in the message.</param>
/// <param name="Width">Two for a count or an RDLENGTH, one for a label or character-string length.</param>
/// <param name="Name">What it is, for the failure message.</param>
/// <param name="Value">What it holds in the sample.</param>
public sealed record DnsLengthField(int Offset, int Width, string Name, int Value);
