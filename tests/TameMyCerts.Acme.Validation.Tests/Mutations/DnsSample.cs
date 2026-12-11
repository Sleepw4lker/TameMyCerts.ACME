namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>A known-good DNS answer that <see cref="DnsMessages"/> built, and where its length fields sit.</summary>
/// <param name="Name">Which sample it is, for the test's name.</param>
/// <param name="Message">The message, without the two-octet length TCP puts before it.</param>
/// <param name="LengthFields">Every count, RDLENGTH, label length and character-string length in it.</param>
public sealed record DnsSample(string Name, byte[] Message, IReadOnlyList<DnsLengthField> LengthFields);
