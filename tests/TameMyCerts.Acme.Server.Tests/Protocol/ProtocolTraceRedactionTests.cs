using System.Buffers.Text;
using System.Text;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// Nonce values never reach a sink; their presence and length stay visible, and every other byte
/// of what the client sent is shown as sent.
/// </summary>
public sealed class ProtocolTraceRedactionTests
{
    private const string Nonce = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde";

    private static string B64(string text) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(text));

    [Fact]
    public void The_Replay_Nonce_header_is_shown_by_length_only_and_other_headers_as_they_are()
    {
        Assert.Equal("Replay-Nonce: <nonce redacted; 43 chars>", ProtocolTraceRedaction.Header("Replay-Nonce", Nonce));
        Assert.Equal("replay-nonce: <nonce redacted; 43 chars>", ProtocolTraceRedaction.Header("replay-nonce", Nonce));
        Assert.Equal("Content-Type: application/jose+json", ProtocolTraceRedaction.Header("Content-Type", "application/jose+json"));
    }

    [Fact]
    public void A_JWS_protected_header_is_shown_decoded_with_the_nonce_redacted_and_nothing_else_touched()
    {
        // The header's own formatting is what the trace exists to show: the key order, the
        // spacing, the exact spelling. Only the nonce value goes.
        string header = "{\"alg\":\"ES256\", \"nonce\":\"" + Nonce + "\",\"url\":\"https://acme.example.test/acme/new-account\",\"jwk\":{\"kty\":\"EC\"}}";
        string body = "{\"protected\":\"" + B64(header) + "\",\"payload\":\"" + B64("{\"termsOfServiceAgreed\":true}") + "\",\"signature\":\"sig\"}";

        string traced = ProtocolTraceRedaction.RequestBody(body);

        Assert.DoesNotContain(Nonce, traced);
        Assert.DoesNotContain(B64(header), traced);
        Assert.Contains("\"protected\":<" + B64(header).Length + " chars base64url; decoded: {\"alg\":\"ES256\", \"nonce\":\"<nonce redacted; 43 chars>\",\"url\":\"https://acme.example.test/acme/new-account\",\"jwk\":{\"kty\":\"EC\"}}>", traced);
        Assert.Contains("\"payload\":\"" + B64("{\"termsOfServiceAgreed\":true}") + "\"", traced);
        Assert.Contains("\"signature\":\"sig\"", traced);
    }

    [Fact]
    public void A_header_without_a_nonce_is_shown_decoded_as_it_is()
    {
        string header = "{\"alg\":\"ES256\",\"url\":\"x\"}";

        Assert.Contains("decoded: " + header + ">", ProtocolTraceRedaction.RequestBody("{\"protected\":\"" + B64(header) + "\"}"));
    }

    [Fact]
    public void The_inner_JWS_of_a_key_rollover_is_redacted_too_since_a_nonce_in_it_is_still_unspent()
    {
        string innerHeader = "{\"alg\":\"ES256\",\"nonce\":\"" + Nonce + "\",\"url\":\"x\",\"jwk\":{}}";
        string inner = "{\"protected\":\"" + B64(innerHeader) + "\",\"payload\":\"" + B64("{\"account\":\"a\"}") + "\",\"signature\":\"inner\"}";
        string outerHeader = "{\"alg\":\"ES256\",\"nonce\":\"" + Nonce.ToUpperInvariant() + "\",\"url\":\"x\",\"kid\":\"a\"}";
        string body = "{\"protected\":\"" + B64(outerHeader) + "\",\"payload\":\"" + B64(inner) + "\",\"signature\":\"outer\"}";

        string traced = ProtocolTraceRedaction.RequestBody(body);

        Assert.DoesNotContain(Nonce, traced);
        Assert.DoesNotContain(Nonce.ToUpperInvariant(), traced);
        Assert.DoesNotContain(B64(inner), traced);
        Assert.Contains("\"payload\":<" + B64(inner).Length + " chars base64url; decoded: {\"protected\":<", traced);
        Assert.Contains("\"signature\":\"inner\"", traced);
        Assert.Contains("\"signature\":\"outer\"", traced);
        Assert.Contains("\"payload\":\"" + B64("{\"account\":\"a\"}") + "\"", traced);
    }

    [Fact]
    public void A_protected_segment_that_decodes_as_nothing_is_shown_by_length_only_and_a_payload_left_as_sent()
    {
        // Five characters cannot be base64 of any kind: the segments match the shape but do not
        // decode. A protected segment might still be a nonce in some spelling, so it is not shown.
        string body = "{\"protected\":\"abcde\",\"payload\":\"vwxyz\"}";

        Assert.Equal("{\"protected\":<5 chars; not decodable, not shown>,\"payload\":\"vwxyz\"}", ProtocolTraceRedaction.RequestBody(body));
    }

    [Fact]
    public void A_protected_segment_in_standard_base64_with_padding_is_still_decoded_and_redacted_and_said_to_be_so()
    {
        // Standard base64 with padding is a client bug the trace exists to find, and the nonce in
        // it is just as unspent.
        string header = "{\"alg\":\"ES256\",\"nonce\":\"" + Nonce + "\",\"url\":\"x\"}";
        string standard = Convert.ToBase64String(Encoding.UTF8.GetBytes(header));
        Assert.Contains('=', standard);

        string traced = ProtocolTraceRedaction.RequestBody("{\"protected\":\"" + standard + "\"}");

        Assert.DoesNotContain(Nonce, traced);
        Assert.DoesNotContain(standard, traced);
        Assert.Contains(" chars base64, not base64url; decoded: {\"alg\":\"ES256\",\"nonce\":\"<nonce redacted; 43 chars>\",\"url\":\"x\"}>", traced);
    }

    [Fact]
    public void A_protected_segment_that_starts_with_a_character_only_standard_base64_has_is_decoded_as_standard_base64()
    {
        // "/w==" is the octet 0xFF in standard base64; base64url has no '/', so read that way it
        // would not decode at all, and the alphabet the client used would go unnoticed.
        string traced = ProtocolTraceRedaction.RequestBody("{\"protected\":\"/w==\"}");

        Assert.Equal("{\"protected\":<4 chars base64, not base64url; decoded: <not JSON; not shown>>}", traced);
    }

    private static string Jws(string payload) =>
        "{\"protected\":\"" + B64("{\"alg\":\"ES256\",\"url\":\"x\"}") + "\",\"payload\":\"" + B64(payload) + "\",\"signature\":\"sig\"}";

    [Theory]
    [InlineData("""{"contact":["mailto:admin@example.test"]}""", """{"contact":<contact redacted; 1 entries>}""")]
    [InlineData("""{ "termsOfServiceAgreed" : true , "contact" : [ "mailto:a@example.test", "tel:+1", 3, [4], {"a":5} ] }""", """{ "termsOfServiceAgreed" : true , "contact" : <contact redacted; 5 entries> }""")]
    [InlineData("""{"contact":[]}""", """{"contact":<contact redacted; 0 entries>}""")]
    [InlineData("""{"contact":"mailto:admin@example.test","status":"valid"}""", """{"contact":<contact redacted; 1 entries>,"status":"valid"}""")]
    [InlineData("""{"contact":42}""", """{"contact":<contact redacted; 1 entries>}""")]
    [InlineData("""{"contact":{"mailto":"admin@example.test"}}""", """{"contact":<contact redacted; 1 entries>}""")]
    [InlineData("""{"contact":null}""", """{"contact":<contact redacted; 1 entries>}""")]
    [InlineData("""{"contact":["a"],"x":1,"contact":["b","c"]}""", """{"contact":<contact redacted; 1 entries>,"x":1,"contact":<contact redacted; 2 entries>}""")]
    [InlineData("""{"\u0063ontact":["mailto:admin@example.test"]}""", """{"\u0063ontact":<contact redacted; 1 entries>}""")]
    public void A_payload_with_a_contact_is_shown_decoded_with_the_value_replaced_by_its_entry_count_and_nothing_else_touched(
        string payload,
        string shown)
    {
        string traced = ProtocolTraceRedaction.RequestBody(Jws(payload));

        Assert.DoesNotContain(B64(payload), traced);
        Assert.DoesNotContain("example.test", traced);
        Assert.Contains($"\"payload\":<{B64(payload).Length} chars base64url; decoded: {shown}>", traced);
        Assert.Contains("\"signature\":\"sig\"", traced);
    }

    [Theory]
    [InlineData("""{"termsOfServiceAgreed":true}""")]
    [InlineData("""{"a":{"contact":["mailto:admin@example.test"]}}""")]
    [InlineData("""["contact"]""")]
    [InlineData("not json at all")]
    [InlineData("")]
    public void A_payload_without_a_top_level_contact_is_left_encoded_as_sent(string payload)
    {
        Assert.Contains("\"payload\":\"" + B64(payload) + "\"", ProtocolTraceRedaction.RequestBody(Jws(payload)));
    }

    [Fact]
    public void A_payload_that_is_not_JSON_but_mentions_a_contact_is_not_shown_at_all()
    {
        string payload = "{\"contact\":[\"mailto:admin@example.test\"";

        string traced = ProtocolTraceRedaction.RequestBody(Jws(payload));

        Assert.DoesNotContain("example.test", traced);
        Assert.DoesNotContain(B64(payload), traced);
        Assert.Contains($"\"payload\":<{B64(payload).Length} chars base64url; decoded: <not JSON; not shown, it mentions a contact>>", traced);
    }

    private const string Address = "alice@example.test";

    private static string Jws(string header, string payload) =>
        "{\"protected\":\"" + B64(header) + "\",\"payload\":\"" + B64(payload) + "\",\"signature\":\"sig\"}";

    [Fact]
    public void A_newAccount_payload_with_an_external_account_binding_has_its_contact_redacted_and_the_binding_header_shown_decoded()
    {
        // Every client configured with EAB credentials sends this beside its contact.
        string eabHeader = "{\"alg\":\"HS256\",\"kid\":\"kid-1\",\"url\":\"https://acme.example.test/acme/new-account\"}";
        string eabPayload = B64("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"x\",\"y\":\"y\"}");
        string payload = "{\"termsOfServiceAgreed\":true,\"contact\":[\"mailto:" + Address + "\"],\"externalAccountBinding\":{\"protected\":\""
            + B64(eabHeader) + "\",\"payload\":\"" + eabPayload + "\",\"signature\":\"mac\"}}";

        string traced = ProtocolTraceRedaction.RequestBody(Jws(payload));

        Assert.DoesNotContain(Address, traced);
        Assert.DoesNotContain(B64(payload), traced);
        Assert.Contains(
            $"\"payload\":<{B64(payload).Length} chars base64url; decoded: {{\"termsOfServiceAgreed\":true,\"contact\":<contact redacted; 1 entries>,"
            + $"\"externalAccountBinding\":{{\"protected\":<{B64(eabHeader).Length} chars base64url; decoded: {eabHeader}>,\"payload\":\"{eabPayload}\",\"signature\":\"mac\"}}}}>",
            traced);
    }

    [Fact]
    public void A_payload_with_a_contact_and_any_nested_protected_member_has_its_contact_redacted()
    {
        string payload = "{\"contact\":[\"mailto:" + Address + "\"],\"x\":{\"protected\":\"e30\"}}";

        string traced = ProtocolTraceRedaction.RequestBody(Jws(payload));

        Assert.DoesNotContain(Address, traced);
        Assert.DoesNotContain(B64(payload), traced);
        Assert.Contains(
            $"\"payload\":<{B64(payload).Length} chars base64url; decoded: {{\"contact\":<contact redacted; 1 entries>,\"x\":{{\"protected\":<3 chars base64url; decoded: {{}}>}}}}>",
            traced);
    }

    [Fact]
    public void A_payload_that_is_a_JWS_of_its_own_beside_a_contact_has_its_contact_and_the_nonces_in_it_redacted()
    {
        // A key rollover's payload is a JWS at the payload's own top level; a contact beside it,
        // and one in the payload of that JWS, are redacted as well as its nonce.
        string innerHeader = "{\"alg\":\"ES256\",\"nonce\":\"" + Nonce + "\",\"url\":\"x\",\"jwk\":{}}";
        string innerPayload = "{\"account\":\"a\",\"contact\":[\"mailto:bob@example.test\",\"mailto:carol@example.test\"]}";
        string payload = "{\"protected\":\"" + B64(innerHeader) + "\",\"contact\":[\"mailto:" + Address + "\"],\"payload\":\"" + B64(innerPayload)
            + "\",\"signature\":\"inner\"}";

        string traced = ProtocolTraceRedaction.RequestBody(Jws(payload));

        Assert.DoesNotContain(Address, traced);
        Assert.DoesNotContain("bob@", traced);
        Assert.DoesNotContain("carol@", traced);
        Assert.DoesNotContain(Nonce, traced);
        Assert.Contains(
            $"\"payload\":<{B64(payload).Length} chars base64url; decoded: {{"
            + $"\"protected\":<{B64(innerHeader).Length} chars base64url; decoded: {{\"alg\":\"ES256\",\"nonce\":\"<nonce redacted; 43 chars>\",\"url\":\"x\",\"jwk\":{{}}}}>,"
            + "\"contact\":<contact redacted; 1 entries>,"
            + $"\"payload\":<{B64(innerPayload).Length} chars base64url; decoded: {{\"account\":\"a\",\"contact\":<contact redacted; 2 entries>}}>,"
            + "\"signature\":\"inner\"}>",
            traced);
    }

    [Fact]
    public void An_account_update_with_a_contact_and_a_nested_protected_member_has_its_contact_and_the_nonce_in_it_redacted()
    {
        // A POST to the Account URL goes through the same path as newAccount.
        string header = "{\"alg\":\"ES256\",\"kid\":\"https://acme.example.test/acme/acct/1\",\"nonce\":\"" + Nonce.ToUpperInvariant()
            + "\",\"url\":\"https://acme.example.test/acme/acct/1\"}";
        string nested = "{\"nonce\":\"" + Nonce + "\"}";
        string payload = "{\"contact\":[\"mailto:" + Address + "\",\"mailto:dave@example.test\"],\"x\":{\"protected\":\"" + B64(nested) + "\"}}";

        string traced = ProtocolTraceRedaction.RequestBody(Jws(header, payload));

        Assert.DoesNotContain(Address, traced);
        Assert.DoesNotContain("dave@", traced);
        Assert.DoesNotContain(Nonce, traced);
        Assert.DoesNotContain(Nonce.ToUpperInvariant(), traced);
        Assert.Contains(
            $"\"payload\":<{B64(payload).Length} chars base64url; decoded: {{\"contact\":<contact redacted; 2 entries>,"
            + $"\"x\":{{\"protected\":<{B64(nested).Length} chars base64url; decoded: {{\"nonce\":\"<nonce redacted; 43 chars>\"}}>}}}}>",
            traced);
    }

    [Fact]
    public void A_body_that_is_not_a_JWS_at_all_is_left_as_sent()
    {
        Assert.Equal("", ProtocolTraceRedaction.RequestBody(""));
        Assert.Equal("{\"csr\":\"MIIB\"}", ProtocolTraceRedaction.RequestBody("{\"csr\":\"MIIB\"}"));
    }

    [Fact]
    public void A_body_with_nothing_to_redact_is_the_very_text_it_was_even_one_UTF8_cannot_carry()
    {
        // Nothing was replaced, so the text is handed back rather than rebuilt from its UTF-8 bytes,
        // which would turn a lone surrogate into a replacement character.
        string body = "{\"csr\":\"MIIB\uD800\"}";

        Assert.Equal(body, ProtocolTraceRedaction.RequestBody(body));
    }

    [Fact]
    public void A_nonce_a_badNonce_problem_echoes_is_redacted_in_the_response_body()
    {
        string body = "{\"type\":\"urn:ietf:params:acme:error:badNonce\",\"detail\":\"JWS has an invalid anti-replay nonce: \\\"" + Nonce + "\\\"\",\"status\":400}";

        string traced = ProtocolTraceRedaction.ResponseBody(body);

        Assert.DoesNotContain(Nonce, traced);
        Assert.Contains("anti-replay nonce: \\\"<nonce redacted; 43 chars>\\\"", traced);
    }

    [Fact]
    public void Any_other_response_body_is_shown_as_sent()
    {
        Assert.Equal("{\"status\":\"valid\"}", ProtocolTraceRedaction.ResponseBody("{\"status\":\"valid\"}"));
    }

    [Fact]
    public void A_segment_written_with_a_JSON_escape_is_still_redacted_rather_than_shown_encoded_as_sent()
    {
        // The JSON escape of "e" (backslash, u0065) is "e" to every JSON reader, the JWS reader's included, so this is the same
        // request as one without the escape. The segments are base64url anyone can decode: shown
        // as sent, they carry the unspent nonce and the contact address into the trace.
        string header = B64("{\"alg\":\"ES256\",\"nonce\":\"" + Nonce + "\",\"url\":\"x\",\"jwk\":{}}");
        string payload = B64("{\"contact\":[\"mailto:admin@example.test\"],\"termsOfServiceAgreed\":true}");
        Assert.Equal('e', header[0]);
        Assert.Equal('e', payload[0]);
        string body = "{\"protected\":\"\\u0065" + header[1..] + "\",\"payload\":\"\\u0065" + payload[1..] + "\",\"signature\":\"sig\"}";

        string traced = ProtocolTraceRedaction.RequestBody(body);

        Assert.DoesNotContain(header[1..], traced);
        Assert.DoesNotContain(payload[1..], traced);
        Assert.DoesNotContain(Nonce, traced);
        Assert.DoesNotContain("admin@example.test", traced);
        Assert.Contains($"\"protected\":<{header.Length} chars base64url, written with JSON escapes; decoded: {{\"alg\":\"ES256\",\"nonce\":\"<nonce redacted; 43 chars>\",", traced);
        Assert.Contains($"\"payload\":<{payload.Length} chars base64url, written with JSON escapes; decoded: {{\"contact\":<contact redacted; 1 entries>,", traced);
    }

    [Fact]
    public void A_nonce_member_whose_name_is_written_with_a_JSON_escape_is_still_redacted()
    {
        // The JWS reader matches the member by its decoded name, so this nonce is read and spent
        // like any other, and is as unspent as any other until then.
        string header = "{\"alg\":\"ES256\",\"non\\u0063e\":\"" + Nonce + "\",\"url\":\"x\"}";

        string traced = ProtocolTraceRedaction.RequestBody("{\"protected\":\"" + B64(header) + "\"}");

        Assert.DoesNotContain(Nonce, traced);
        Assert.Contains("decoded: {\"alg\":\"ES256\",\"non\\u0063e\":\"<nonce redacted; 43 chars>\",\"url\":\"x\"}>", traced);
    }

    [Fact]
    public void Every_copy_of_a_member_given_twice_is_redacted_whichever_one_a_reader_keeps()
    {
        string first = "{\"nonce\":\"" + Nonce + "\",\"nonce\":\"" + Nonce.ToUpperInvariant() + "\"}";
        string second = "{\"nonce\":\"" + Nonce.ToLowerInvariant() + "\"}";
        string body = "{\"protected\":\"" + B64(first) + "\",\"payload\":\"\",\"protected\":\"" + B64(second) + "\",\"signature\":\"sig\"}";

        string traced = ProtocolTraceRedaction.RequestBody(body);

        Assert.DoesNotContain(Nonce, traced);
        Assert.DoesNotContain(Nonce.ToUpperInvariant(), traced);
        Assert.DoesNotContain(Nonce.ToLowerInvariant(), traced);
        Assert.Contains("decoded: {\"nonce\":\"<nonce redacted; 43 chars>\",\"nonce\":\"<nonce redacted; 43 chars>\"}>", traced);
        Assert.Contains("decoded: {\"nonce\":\"<nonce redacted; 43 chars>\"}>", traced);
    }

    [Theory]
    [InlineData("""{"nonce":["NONCE"]}""", """{"nonce":<nonce redacted; 9 chars>}""")]
    [InlineData("""{"jwk":{"nonce":"NONCE"}}""", """{"jwk":{"nonce":"<nonce redacted; 5 chars>"}}""")]
    public void A_nonce_member_of_any_type_and_at_any_depth_is_redacted(string header, string shown)
    {
        string traced = ProtocolTraceRedaction.RequestBody("{\"protected\":\"" + B64(header) + "\"}");

        Assert.DoesNotContain("NONCE", traced);
        Assert.Contains("decoded: " + shown + ">", traced);
    }

    [Fact]
    public void A_protected_header_that_is_not_JSON_is_not_shown_since_nothing_tells_where_its_nonce_is()
    {
        string header = "{\"non\\u0063e\":\"" + Nonce + "\"";

        string traced = ProtocolTraceRedaction.RequestBody("{\"protected\":\"" + B64(header) + "\"}");

        Assert.Equal($"{{\"protected\":<{B64(header).Length} chars base64url; decoded: <not JSON; not shown>>}}", traced);
    }

    [Fact]
    public void A_body_that_is_not_JSON_is_shown_by_length_only_since_nothing_tells_where_its_segments_are()
    {
        // The compact serialization (RFC 7515 §7.1) is a client bug the reader refuses, but its
        // first part is the protected header and still carries an unspent nonce.
        string header = B64("{\"alg\":\"ES256\",\"nonce\":\"" + Nonce + "\",\"url\":\"x\"}");
        string body = header + "." + B64("{}") + ".sig";

        Assert.Equal($"<{body.Length} chars; not JSON, not shown>", ProtocolTraceRedaction.RequestBody(body));
    }

    [Theory]
    [InlineData("protected")]
    [InlineData("payload")]
    public void A_segment_holding_an_escape_no_string_can_hold_is_not_shown(string member)
    {
        // An escaped lone surrogate parses as JSON but is no string: no reader can tell what the
        // segment is, so it is not shown.
        string segment = B64("{\"contact\":[\"mailto:admin@example.test\"],\"nonce\":\"" + Nonce + "\"}");
        string body = "{\"" + member + "\":\"" + segment + "\\uD800\"}";

        Assert.Equal($"{{\"{member}\":<{segment.Length + 6} chars; not readable, not shown>}}", ProtocolTraceRedaction.RequestBody(body));
    }

    [Fact]
    public void A_segment_member_that_is_not_a_string_is_shown_as_sent_but_for_any_segment_inside_it()
    {
        string header = "{\"nonce\":\"" + Nonce + "\"}";
        string body = "{\"protected\":{\"protected\":\"" + B64(header) + "\"},\"payload\":7}";

        Assert.Equal(
            $"{{\"protected\":{{\"protected\":<{B64(header).Length} chars base64url; decoded: {{\"nonce\":\"<nonce redacted; 43 chars>\"}}>}},\"payload\":7}}",
            ProtocolTraceRedaction.RequestBody(body));
    }

    [Fact]
    public void A_request_body_is_shown_with_its_own_spacing_and_member_order()
    {
        string header = "{\"alg\":\"ES256\",\"url\":\"x\"}";
        string body = "{ \"signature\" : \"sig\" ,\n \"protected\" : \"" + B64(header) + "\" }";

        Assert.Equal(
            $"{{ \"signature\" : \"sig\" ,\n \"protected\" : <{B64(header).Length} chars base64url; decoded: {header}> }}",
            ProtocolTraceRedaction.RequestBody(body));
    }
}
