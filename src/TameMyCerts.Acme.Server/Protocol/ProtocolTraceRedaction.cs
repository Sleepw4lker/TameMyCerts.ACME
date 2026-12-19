using System.Buffers.Text;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// Takes nonce values and contact addresses out of a protocol trace while leaving their presence
/// and size visible, and everything else byte for byte as it was.
/// </summary>
/// <remarks>
/// <para>
/// A nonce is the one thing on the wire that must never reach a sink (ADR 0009): whoever reads
/// the Diagnostic Log could otherwise replay one. Whether a response carried one, and how long
/// it was, stays visible, because that decides whether some clients retry.
/// </para>
/// <para>
/// In a request the nonce lives in the JWS protected header, base64url-encoded, so the encoded
/// segment is the nonce too and is never shown. It is shown decoded instead, with the nonce
/// value replaced and every other byte of the header as the client sent it — several client
/// accommodations are byte-level formatting of exactly that header. A segment that is not
/// base64url — padded, or standard base64, which is the kind of quirk the trace exists to find —
/// is decoded as what it is and said to be so; one that decodes as nothing is shown by length
/// only, since it might still be a nonce in some spelling. A key rollover carries a second JWS in
/// its payload, and a newAccount payload may carry one as its external account binding; the
/// header of either may carry a nonce as well. Such a payload is treated the same way, and any
/// other payload is left encoded and untouched.
/// </para>
/// <para>
/// A contact address is personal data the ACME Server discards, so it must not reach a sink either
/// (ADR 0009), and base64url hides nothing. A payload with a top-level <c>contact</c> member is
/// therefore shown decoded, the way a protected header is, with the member's value, of whatever
/// JSON type, replaced by the number of entries it held. The contact and any JWS nested in the same
/// payload are redacted in one pass, so that neither keeps the other from being redacted.
/// </para>
/// <para>
/// Members are found the way the JWS reader finds them: by parsing the body as JSON and comparing
/// decoded names, so a JSON escape in a name or a segment hides nothing, and every copy of a member
/// given twice is redacted, whichever one a reader keeps. What is not JSON is not shown, since
/// nothing tells where in it a segment or a nonce is: a request body by its length only, a
/// protected header not at all.
/// </para>
/// <para>
/// The one expression, for a nonce a response echoes, is compiled at first use rather than
/// source-generated: the generator would emit a matching engine into this assembly, which the
/// coverage floor (ADR 0010) then holds to account for branches nothing of ours can reach.
/// </para>
/// </remarks>
public static class ProtocolTraceRedaction
{
    /// <summary>The header whose value is redacted wherever it appears, request or response.</summary>
    public const string ReplayNonceHeader = "Replay-Nonce";

    // Stryker disable once Bitwise: without IgnoreCase, CultureInvariant changes no match, and Compiled changes only the speed
    private static readonly Regex s_echoedNonce = new(
        "(anti-replay nonce: \\\\\")([^\\\\\"]*)(\\\\\")",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly string[] s_segments = ["protected", "payload"];
    private static readonly string[] s_nonce = ["nonce"];
    private static readonly string[] s_payloadMembers = ["protected", "payload", "contact"];

    /// <summary>
    /// What stands in for the value of a member, given a reader at the value's first token and
    /// the value's text as sent; null leaves it as sent and looks inside it.
    /// </summary>
    private delegate string? Rewrite(string member, ref Utf8JsonReader value, string sent);

    /// <summary>What stands in for a nonce: its length, never its value.</summary>
    public static string Placeholder(int length) => $"<nonce redacted; {length} chars>";

    /// <summary>A header line, with the nonce header's value replaced.</summary>
    public static string Header(string name, string value) =>
        string.Equals(name, ReplayNonceHeader, StringComparison.OrdinalIgnoreCase)
            ? $"{name}: {Placeholder(value.Length)}"
            : $"{name}: {value}";

    /// <summary>
    /// A request body as sent, except that every JWS protected header is shown decoded with its
    /// nonce redacted, and a body that is not JSON is shown by its length only.
    /// </summary>
    public static string RequestBody(string body) =>
        body.Length is 0 ? body : RedactSegments(body) ?? $"<{body.Length} chars; not JSON, not shown>";

    /// <summary>A response body as sent, except that a nonce a badNonce problem echoes is redacted.</summary>
    public static string ResponseBody(string body) =>
        s_echoedNonce.Replace(body, match => match.Groups[1].Value + Placeholder(match.Groups[2].Value.Length) + match.Groups[3].Value);

    /// <summary>What stands in for the value of a <c>contact</c> member: how many entries it had, never what they were.</summary>
    public static string ContactPlaceholder(int entries) => $"<contact redacted; {entries} entries>";

    /// <summary>The JSON with its <c>protected</c> and <c>payload</c> segments redacted, at any depth; null when it is not JSON.</summary>
    private static string? RedactSegments(string json) => RewriteMembers(json, s_segments, RedactSegment);

    private static string? RedactSegment(string member, ref Utf8JsonReader value, string sent)
    {
        if (value.TokenType is not JsonTokenType.String)
        {
            return null;
        }

        // A client writing a segment with JSON escapes is the kind of quirk the trace exists to find.
        string escapes = value.ValueIsEscaped ? ", written with JSON escapes" : string.Empty;
        string segment;

        try
        {
            // A String token reads as a string or throws; it is never null.
            segment = value.GetString()!;
        }
        catch (InvalidOperationException)
        {
            // An escaped lone surrogate: JSON, but no string any reader can tell the segment from.
            return $"<{sent.Length - 2} chars; not readable, not shown>";
        }

        Segment decoded = Decode(segment);

        if (member is "protected")
        {
            return decoded.Text is null
                ? $"<{segment.Length} chars{escapes}; not decodable, not shown>"
                : Shown(segment, decoded, escapes, RedactNonce(decoded.Text));
        }

        if (decoded.Text is null)
        {
            return null;
        }

        string payload = RedactPayload(decoded.Text);

        return payload == decoded.Text ? null : Shown(segment, decoded, escapes, payload);
    }

    /// <summary>
    /// The payload with its top-level <c>contact</c> member replaced by how many entries it held,
    /// whatever JSON type it is, its <c>protected</c> and <c>payload</c> segments redacted at any
    /// depth, and every other byte as sent. A payload that is not JSON but still mentions a contact
    /// is not shown at all, since nothing tells where the address is.
    /// </summary>
    /// <remarks>
    /// A key rollover's payload is a JWS of its own, with a protected header of its own, and a
    /// newAccount payload may carry one too, as its external account binding, beside its contact.
    /// Both are redacted in the one pass: neither placeholder is JSON, so a second pass over the
    /// first one's text would find nothing it could read.
    /// </remarks>
    private static string RedactPayload(string payload) =>
        RewriteMembers(payload, s_payloadMembers, RedactPayloadMember)
        ?? (payload.Contains("contact", StringComparison.OrdinalIgnoreCase) ? "<not JSON; not shown, it mentions a contact>" : payload);

    /// <summary>A <c>contact</c> member only at the top level, where the account's addresses are; a segment at any depth.</summary>
    private static string? RedactPayloadMember(string member, ref Utf8JsonReader value, string sent)
    {
        if (member is not "contact")
        {
            return RedactSegment(member, ref value, sent);
        }

        // A value of a top-level member is at depth 1, the start of an array or object included.
        return value.CurrentDepth is not 1
            ? null
            : ContactPlaceholder(value.TokenType is JsonTokenType.StartArray ? CountEntries(ref value) : 1);
    }

    private static string Shown(string segment, Segment decoded, string escapes, string redacted) =>
        $"<{segment.Length} chars {decoded.Encoding}{escapes}; decoded: {redacted}>";

    /// <summary>
    /// The protected header with the value of every <c>nonce</c> member, at any depth and of any
    /// type, replaced by its length. A header that is not JSON is not shown at all.
    /// </summary>
    private static string RedactNonce(string header) =>
        RewriteMembers(header, s_nonce, NoncePlaceholder) ?? "<not JSON; not shown>";

    private static string? NoncePlaceholder(string member, ref Utf8JsonReader value, string sent) =>
        value.TokenType is JsonTokenType.String ? $"\"{Placeholder(sent.Length - 2)}\"" : Placeholder(sent.Length);

    /// <summary>
    /// The JSON with the value of every member named one of <paramref name="members"/>, matched by
    /// its decoded name, replaced by what <paramref name="rewrite"/> makes of it, and every other
    /// byte as sent; the same text when nothing was replaced, and null when it is not JSON.
    /// </summary>
    private static string? RewriteMembers(string json, string[] members, Rewrite rewrite)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        StringBuilder rewritten = new();
        int copied = 0;

        try
        {
            Utf8JsonReader reader = new(bytes);

            while (reader.Read())
            {
                if (reader.TokenType is not JsonTokenType.PropertyName)
                {
                    continue;
                }

                string? member = Named(ref reader, members);

                if (member is null)
                {
                    continue;
                }

                reader.Read();

                int start = (int)reader.TokenStartIndex;
                Utf8JsonReader end = reader;
                end.Skip();
                Utf8JsonReader value = reader;
                string? replacement = rewrite(member, ref value, Encoding.UTF8.GetString(bytes, start, (int)end.BytesConsumed - start));

                if (replacement is null)
                {
                    continue;
                }

                rewritten.Append(Encoding.UTF8.GetString(bytes, copied, start - copied)).Append(replacement);
                copied = (int)end.BytesConsumed;
                reader = end;
            }
        }
        catch (JsonException)
        {
            return null;
        }

        return copied is 0 ? json : rewritten.Append(Encoding.UTF8.GetString(bytes, copied, bytes.Length - copied)).ToString();
    }

    /// <summary>Which of <paramref name="members"/> the property name the reader stands at is, once its escapes are decoded.</summary>
    private static string? Named(ref Utf8JsonReader reader, string[] members)
    {
        foreach (string member in members)
        {
            if (reader.ValueTextEquals(member))
            {
                return member;
            }
        }

        return null;
    }

    /// <summary>The elements of the array the reader stands at the start of, counted without moving the reader.</summary>
    private static int CountEntries(ref Utf8JsonReader reader)
    {
        Utf8JsonReader probe = reader;
        int depth = probe.CurrentDepth + 1;
        int entries = 0;

        // The array is closed before the text ends, or the reader throws: Read never runs dry here.
        probe.Read();

        while (probe.CurrentDepth >= depth)
        {
            if (probe.CurrentDepth == depth && probe.TokenType is not (JsonTokenType.EndArray or JsonTokenType.EndObject))
            {
                entries++;
            }

            probe.Read();
        }

        return entries;
    }

    /// <summary>
    /// The segment as text, naming the alphabet it was in. A segment with a character only
    /// standard base64 has — padding included, which the base64url decoder would let pass — is
    /// decoded as standard base64 and said to be, since a client sending one is the kind of
    /// quirk the trace exists to find.
    /// </summary>
    private static Segment Decode(string segment)
    {
        bool standard = segment.AsSpan().IndexOfAny("+/=") >= 0;

        try
        {
            return standard
                ? new Segment(Encoding.UTF8.GetString(Convert.FromBase64String(segment)), "base64, not base64url")
                : new Segment(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(segment)), "base64url");
        }
        catch (FormatException)
        // Stryker disable once Block: without the block the method returns the default Segment, which has no text either, and the alphabet of a segment without text is never read
        {
            // Stryker disable once String: a segment that does not decode is never shown, so its alphabet is never read
            return new Segment(null, string.Empty);
        }
    }

    private readonly record struct Segment(string? Text, string Encoding);
}
