namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The record of <c>dns-persist-01</c> (draft-ietf-acme-dns-persist-03 §4.1): the hash its
/// <c>accounturi</c> carries, and how a TXT record is read.
/// </summary>
public sealed class DnsPersistRecordTests
{
    private static readonly string[] s_issuers = ["authority.example", "ca.example.net"];

    /// <summary>The thumbprint, Account URL and prefix of the draft's test vector (§13.2).</summary>
    private const string DraftKey = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    private const string DraftAccountUrl = "https://ca.example/acct/123";
    private const string DraftPrefix = "https://ca.example/account-hash/";

    [Fact]
    public void Hashes_the_name_key_and_Account_URL_as_the_draft_s_test_vector_does()
    {
        Assert.Equal(
            DraftPrefix + "sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw",
            DnsPersistRecord.HashedAccountUri(DraftPrefix, "example.com", DraftKey, DraftAccountUrl));
    }

    [Fact]
    public void Hashes_the_domain_omitted_form_as_the_draft_s_test_vector_does()
    {
        Assert.Equal(
            DraftPrefix + "sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
            DnsPersistRecord.HashedAccountUri(DraftPrefix, DnsPersistRecord.DomainOmitted, DraftKey, DraftAccountUrl));
    }

    [Fact]
    public void Reads_the_record_the_draft_gives_as_its_example()
    {
        // The presentation form wraps the value over lines; the character-strings of the RDATA
        // are joined before they reach the parser.
        const string text = "authority.example; accounturi=https://ca.example/account-hash/sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw";

        DnsPersistRecordKind kind = DnsPersistRecord.Read(text, s_issuers, out DnsPersistRecord? record, out string? problem);

        Assert.Equal(DnsPersistRecordKind.Readable, kind);
        Assert.Null(problem);
        Assert.Equal("https://ca.example/account-hash/sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw", record!.AccountUri);
        Assert.False(record.AllowsWildcard);
        Assert.Null(record.PersistUntilUtc);
    }

    [Fact]
    public void Reads_policy_and_persistUntil_whatever_the_case_of_the_tags_and_the_spacing()
    {
        DnsPersistRecordKind kind = DnsPersistRecord.Read(
            "ca.example.net ;\tACCOUNTURI = abc ; Policy=WildCard;persistuntil =1767225600 ;",
            s_issuers,
            out DnsPersistRecord? record,
            out _);

        Assert.Equal(DnsPersistRecordKind.Readable, kind);
        Assert.Equal("abc", record!.AccountUri);
        Assert.True(record.AllowsWildcard);
        Assert.Equal(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), record.PersistUntilUtc);
    }

    [Fact]
    public void Ignores_parameters_it_does_not_know_and_a_policy_value_it_does_not_know()
    {
        DnsPersistRecordKind kind = DnsPersistRecord.Read(
            "authority.example; accounturi=abc; future-parameter=whatever; policy=somethingelse",
            s_issuers,
            out DnsPersistRecord? record,
            out _);

        Assert.Equal(DnsPersistRecordKind.Readable, kind);
        Assert.False(record!.AllowsWildcard);
    }

    [Theory]
    [InlineData("")]
    [InlineData("v=spf1 -all")]
    [InlineData("other.example; accounturi=abc")]
    [InlineData("Authority.Example; accounturi=abc")]
    [InlineData("authority.example.; accounturi=abc")]
    public void Skips_a_record_that_does_not_name_an_issuer_this_ACME_Server_advertises(string text)
    {
        Assert.Equal(DnsPersistRecordKind.ForAnotherIssuer, DnsPersistRecord.Read(text, s_issuers, out DnsPersistRecord? record, out _));
        Assert.Null(record);
    }

    [Theory]
    [InlineData("authority.example", "The parameter 'accounturi' is missing.")]
    [InlineData("authority.example; policy=wildcard", "The parameter 'accounturi' is missing.")]
    [InlineData("authority.example; accounturi=", "The parameter 'accounturi' is missing.")]
    [InlineData("authority.example; accounturi=abc; garbage", "'garbage' is not a tag=value parameter.")]
    [InlineData("authority.example; accounturi=abc;; policy=wildcard", "'' is not a tag=value parameter.")]
    [InlineData("authority.example; -bad=1; accounturi=abc", "'-bad=1' is not a tag=value parameter.")]
    [InlineData("authority.example; =1; accounturi=abc", "'=1' is not a tag=value parameter.")]
    [InlineData("authority.example; accounturi=a b", "'accounturi=a b' is not a tag=value parameter.")]
    [InlineData("authority.example; accounturi=abc; accounturi=def", "The parameter 'accounturi' appears more than once.")]
    [InlineData("authority.example; accounturi=abc; PersistUntil=1; persistUntil=2", "The parameter 'persistUntil' appears more than once.")]
    [InlineData("authority.example; accounturi=abc; persistUntil=tomorrow", "'persistUntil=tomorrow' is not a UNIX timestamp in seconds.")]
    [InlineData("authority.example; accounturi=abc; persistUntil=-1", "'persistUntil=-1' is not a UNIX timestamp in seconds.")]
    [InlineData("authority.example; accounturi=abc; persistUntil=1.5", "'persistUntil=1.5' is not a UNIX timestamp in seconds.")]
    [InlineData("authority.example; accounturi=abc; persistUntil=9223372036854775808", "'persistUntil=9223372036854775808' is not a UNIX timestamp in seconds.")]
    [InlineData("authority.example; accounturi=abc; AccountUri=abc", "The parameter 'AccountUri' appears more than once.")]
    [InlineData("authority.example; accounturi=abc; policy=wildcard; POLICY=wildcard", "The parameter 'POLICY' appears more than once.")]
    [InlineData("authority.example; accounturi=abc; persistUntil=", "'persistUntil=' is not a UNIX timestamp in seconds.")]
    public void Calls_a_record_for_this_issuer_that_cannot_be_read_malformed(string text, string expectedProblem)
    {
        DnsPersistRecordKind kind = DnsPersistRecord.Read(text, s_issuers, out DnsPersistRecord? record, out string? problem);

        Assert.Equal(DnsPersistRecordKind.Malformed, kind);
        Assert.Null(record);
        Assert.Equal(expectedProblem, problem);
    }

    [Fact]
    public void Reads_a_value_wrapped_in_one_pair_of_zone_file_quotes_as_the_unquoted_value()
    {
        DnsPersistRecordKind kind = DnsPersistRecord.Read(
            "\"authority.example; accounturi=abc; policy=wildcard; persistUntil=1767225600\"",
            s_issuers,
            out DnsPersistRecord? record,
            out string? problem);

        Assert.Equal(DnsPersistRecordKind.Readable, kind);
        Assert.Null(problem);
        Assert.Equal("abc", record!.AccountUri);
        Assert.True(record.AllowsWildcard);
        Assert.Equal(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), record.PersistUntilUtc);
    }

    [Fact]
    public void Reads_an_unquoted_value_as_it_always_has()
    {
        DnsPersistRecordKind kind = DnsPersistRecord.Read("authority.example; accounturi=abc", s_issuers, out DnsPersistRecord? record, out _);

        Assert.Equal(DnsPersistRecordKind.Readable, kind);
        Assert.Equal("abc", record!.AccountUri);
    }

    [Fact]
    public void Does_not_take_a_value_with_only_a_leading_quote_for_this_issuer()
    {
        Assert.Equal(
            DnsPersistRecordKind.ForAnotherIssuer,
            DnsPersistRecord.Read("\"authority.example; accounturi=abc", s_issuers, out DnsPersistRecord? record, out _));
        Assert.Null(record);
    }

    [Fact]
    public void Keeps_a_trailing_quote_on_the_value_it_ends_so_that_it_cannot_match_the_hash()
    {
        DnsPersistRecordKind kind = DnsPersistRecord.Read("authority.example; accounturi=abc\"", s_issuers, out DnsPersistRecord? record, out _);

        Assert.Equal(DnsPersistRecordKind.Readable, kind);
        Assert.Equal("abc\"", record!.AccountUri);
    }

    [Fact]
    public void Keeps_quotes_inside_the_value()
    {
        DnsPersistRecordKind kind = DnsPersistRecord.Read("authority.example; accounturi=\"abc\"", s_issuers, out DnsPersistRecord? record, out _);

        Assert.Equal(DnsPersistRecordKind.Readable, kind);
        Assert.Equal("\"abc\"", record!.AccountUri);
    }

    [Fact]
    public void Removes_only_one_pair_of_quotes()
    {
        DnsPersistRecordKind kind = DnsPersistRecord.Read(
            "\"\"authority.example; accounturi=abc\"\"",
            s_issuers,
            out DnsPersistRecord? record,
            out _);

        Assert.Equal(DnsPersistRecordKind.ForAnotherIssuer, kind);
        Assert.Null(record);
    }

    [Theory]
    [InlineData("\"\"")]
    [InlineData("\"")]
    public void Takes_a_value_of_nothing_but_quotes_for_no_issuer(string text)
    {
        Assert.Equal(DnsPersistRecordKind.ForAnotherIssuer, DnsPersistRecord.Read(text, s_issuers, out DnsPersistRecord? record, out _));
        Assert.Null(record);
    }

    [Fact]
    public void Still_skips_a_quoted_value_that_names_another_issuer()
    {
        Assert.Equal(
            DnsPersistRecordKind.ForAnotherIssuer,
            DnsPersistRecord.Read("\"other.example; accounturi=abc\"", s_issuers, out DnsPersistRecord? record, out _));
        Assert.Null(record);
    }

    [Fact]
    public void Still_calls_a_quoted_value_for_this_issuer_that_cannot_be_read_malformed()
    {
        DnsPersistRecordKind kind = DnsPersistRecord.Read("\"authority.example; policy=wildcard\"", s_issuers, out _, out string? problem);

        Assert.Equal(DnsPersistRecordKind.Malformed, kind);
        Assert.Equal("The parameter 'accounturi' is missing.", problem);
    }

    [Fact]
    public void Reads_persistUntil_up_to_2_to_the_63rd_minus_one_and_calls_the_next_one_malformed()
    {
        // Draft -03 §4.1 item 5: "If the value does not have this form, or exceeds
        // 9223372036854775807 (2^63 - 1), the CA MUST treat the record as malformed". A value past
        // the last second a date can hold is a record that never ends in practice.
        DnsPersistRecordKind lastDate = DnsPersistRecord.Read(
            "authority.example; accounturi=abc; persistUntil=253402300799", s_issuers, out DnsPersistRecord? lastDateRecord, out _);
        DnsPersistRecordKind pastDates = DnsPersistRecord.Read(
            "authority.example; accounturi=abc; persistUntil=253402300800", s_issuers, out DnsPersistRecord? pastDatesRecord, out _);
        DnsPersistRecordKind largest = DnsPersistRecord.Read(
            "authority.example; accounturi=abc; persistUntil=9223372036854775807", s_issuers, out DnsPersistRecord? largestRecord, out _);
        DnsPersistRecordKind next = DnsPersistRecord.Read(
            "authority.example; accounturi=abc; persistUntil=9223372036854775808", s_issuers, out _, out string? problem);

        Assert.Equal(DnsPersistRecordKind.Readable, lastDate);
        Assert.Equal(new DateTime(9999, 12, 31, 23, 59, 59, DateTimeKind.Utc), lastDateRecord!.PersistUntilUtc);
        Assert.Equal(DnsPersistRecordKind.Readable, pastDates);
        Assert.Equal(DateTime.MaxValue, pastDatesRecord!.PersistUntilUtc);
        Assert.Equal(DnsPersistRecordKind.Readable, largest);
        Assert.Equal(DateTime.MaxValue, largestRecord!.PersistUntilUtc);
        Assert.Equal(DnsPersistRecordKind.Malformed, next);
        Assert.Equal("'persistUntil=9223372036854775808' is not a UNIX timestamp in seconds.", problem);
    }

    [Fact]
    public void Echoes_at_most_sixty_four_characters_of_a_parameter_it_cannot_read()
    {
        // The record is Account-controlled text: the problem quotes it into the Challenge error,
        // the Diagnostic Log and the Audit Event, so it is echoed the way every request value is.
        string parameter = "\u001b[2K\u202eforged" + new string('a', 2000);

        DnsPersistRecordKind kind = DnsPersistRecord.Read($"authority.example; accounturi=abc; {parameter}", s_issuers, out _, out string? problem);

        Assert.Equal(DnsPersistRecordKind.Malformed, kind);
        Assert.Equal($"'{parameter[..64]}...' is not a tag=value parameter.", problem);
    }

    [Fact]
    public void Never_cuts_the_echo_of_a_parameter_through_a_character_outside_the_basic_plane()
    {
        string parameter = new string('a', 63) + "\U0001F512" + new string('b', 100);

        DnsPersistRecord.Read($"authority.example; accounturi=abc; {parameter}", s_issuers, out _, out string? problem);

        Assert.Equal($"'{new string('a', 63)}...' is not a tag=value parameter.", problem);
    }

    [Fact]
    public void Echoes_at_most_sixty_four_characters_of_a_persistUntil_it_cannot_read()
    {
        string value = new('9', 2000);

        DnsPersistRecord.Read($"authority.example; accounturi=abc; persistUntil={value}", s_issuers, out _, out string? problem);

        Assert.Equal($"'persistUntil={value[..(64 - "persistUntil=".Length)]}...' is not a UNIX timestamp in seconds.", problem);
    }

    [Fact]
    public void Ignores_a_parameter_it_does_not_know_however_often_it_appears()
    {
        // Draft -03 §4.1 item 1: "the server MUST ignore parameters whose names it does not
        // recognize, including repeated occurrences of such parameters."
        DnsPersistRecordKind kind = DnsPersistRecord.Read(
            "authority.example; future=1; accounturi=abc; FUTURE=2; future=3",
            s_issuers,
            out DnsPersistRecord? record,
            out string? problem);

        Assert.Equal(DnsPersistRecordKind.Readable, kind);
        Assert.Null(problem);
        Assert.Equal("abc", record!.AccountUri);
    }

    [Fact]
    public void Hashes_an_A_label_as_the_draft_s_test_vector_does()
    {
        // Draft -03 §13.2: the record at _validation-persist.XN--FA-HIA.example. has the
        // domain_name xn--fa-hia.example, and the key and Account URL of the example.com vector.
        Assert.Equal(
            DraftPrefix + "sha-256/dc3zyKBvsc9_vyWQoZSyM4fgcN0d7jnr61730r7ekAw",
            DnsPersistRecord.HashedAccountUri(DraftPrefix, "xn--fa-hia.example", DraftKey, DraftAccountUrl));
    }
}
