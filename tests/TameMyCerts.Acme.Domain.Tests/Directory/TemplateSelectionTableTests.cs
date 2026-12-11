using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>
/// The table of where requests that name no Profile land: enumerated backwards from the Servable
/// templates, every cell decided by the real selection.
/// </summary>
public sealed class TemplateSelectionTableTests
{
    private const string Server = TestTemplates.ServerAuthentication;
    private const string Client = TestTemplates.ClientAuthentication;
    private const string CodeSigning = "1.3.6.1.5.5.7.3.3";

    private static CertificateTemplate Template(string name, KeyAlgorithm algorithm, int minimum = 2048, params string[] usages) =>
        TestTemplates.Servable(name, 1, algorithm, minimum, usages);

    private static TemplateSelectionEntry Cell(TemplateSelectionTable table, string usages, string key) =>
        Assert.Single(table.Entries, entry => entry.UsageText == usages && entry.Key == key);

    [Fact]
    public void Nothing_Servable_lists_nothing()
    {
        var table = TemplateSelectionTable.Of([]);

        Assert.True(table.IsEmpty);
        Assert.Same(TemplateSelectionTable.Empty, table);
    }

    [Fact]
    public void RSA_is_split_at_each_distinct_minimum_and_curves_get_a_column_each()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("Web2048", KeyAlgorithm.Rsa, 2048),
            Template("Web3072", KeyAlgorithm.Rsa, 3072),
            Template("Web3072b", KeyAlgorithm.Rsa, 3072, Server, Client),
            Template("WebP384", KeyAlgorithm.EcdsaP384),
            Template("WebP256", KeyAlgorithm.EcdsaP256),
        ]);

        Assert.Equal(
            ["RSA of 2048 to 3071 bits", "RSA of at least 3072 bits", "ECDSA P-256", "ECDSA P-384"],
            table.Entries.Where(entry => entry.IsDefault && entry.UsageText == "no usages or Server Authentication").Select(entry => entry.Key));
    }

    [Fact]
    public void The_two_default_rows_are_always_present_and_first_never_merged()
    {
        var table = TemplateSelectionTable.Of([Template("Web", KeyAlgorithm.EcdsaP256)]);

        Assert.Equal(["no usages or Server Authentication", "Server Authentication + Client Authentication"], table.Entries.Select(entry => entry.UsageText));
        Assert.All(table.Entries, entry => Assert.True(entry.IsDefault));
        Assert.Empty(table.Entries[0].ExtendedKeyUsages);
        Assert.Equal([Server, Client], table.Entries[1].ExtendedKeyUsages);
    }

    [Fact]
    public void Usage_rows_are_deduplicated_and_order_insensitive_and_cover_what_the_defaults_do()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("A", KeyAlgorithm.EcdsaP256, 0, Server),
            Template("B", KeyAlgorithm.EcdsaP256, 0, Client, Server),
            Template("C", KeyAlgorithm.EcdsaP256, 0, Client),
            Template("D", KeyAlgorithm.EcdsaP256, 0, Client),
            Template("E", KeyAlgorithm.EcdsaP256, 0, CodeSigning, "1.2.3"),
            Template("F", KeyAlgorithm.EcdsaP256, 0, "1.2.3", CodeSigning),
        ]);

        Assert.Equal(
            [
                "no usages or Server Authentication",
                "Server Authentication + Client Authentication",
                "1.2.3 + Code Signing",
                "Client Authentication",
            ],
            table.Entries.Select(entry => entry.UsageText));
    }

    [Fact]
    public void Fallback_marks_a_cell_the_second_tier_decided()
    {
        var table = TemplateSelectionTable.Of([Template("Both", KeyAlgorithm.EcdsaP256, 0, Server, Client)]);

        TemplateSelectionEntry first = Cell(table, "no usages or Server Authentication", "ECDSA P-256");
        Assert.Equal(TemplateSelectionOutcome.Selected, first.Outcome);
        Assert.True(first.Fallback);
        Assert.Equal("'Both' (fallback)", first.OutcomeText);
        Assert.False(Cell(table, "Server Authentication + Client Authentication", "ECDSA P-256").Fallback);
    }

    [Fact]
    public void A_cell_no_template_takes_is_no_match()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("Web", KeyAlgorithm.EcdsaP256),
            Template("Mail", KeyAlgorithm.EcdsaP384, 0, Client),
        ]);

        TemplateSelectionEntry cell = Cell(table, "no usages or Server Authentication", "ECDSA P-384");

        Assert.Equal(TemplateSelectionOutcome.NoMatch, cell.Outcome);
        Assert.Empty(cell.CertificateTemplates);
        Assert.Equal("refused", cell.OutcomeText);
    }

    [Fact]
    public void Ties_are_listed_in_default_and_special_rows_and_warn_each()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("A", KeyAlgorithm.EcdsaP256),
            Template("B", KeyAlgorithm.EcdsaP256),
            Template("C", KeyAlgorithm.EcdsaP256, 0, Client),
            Template("D", KeyAlgorithm.EcdsaP256, 0, Client),
        ]);

        TemplateSelectionEntry tie = Cell(table, "no usages or Server Authentication", "ECDSA P-256");
        Assert.Equal(TemplateSelectionOutcome.Ambiguous, tie.Outcome);
        Assert.Equal("refused: ambiguous (A = B)", tie.OutcomeText);

        IReadOnlyList<TemplateSelectionWarning> warnings = table.Warnings();

        Assert.Equal(
            ["TemplateSelectionAmbiguous", "TemplateSelectionAmbiguous", "TemplateSelectionAmbiguous", "NoDefaultSelection"],
            warnings.Select(warning => warning.Warning));
        Assert.Equal(
            "A client that names no profile and asks for no usages or Server Authentication with ECDSA P-256 keys is refused: " +
            "'A' and 'B' tie. Name one on the other's Superseded Templates tab, or change the usages or the key of one of them.",
            warnings[0].Detail);
        Assert.Contains("'C' and 'D' tie", warnings[2].Detail);
        Assert.Equal(
            "No Certificate Template is chosen for a request for Server Authentication, or for Server and Client " +
            "Authentication: every client that names no profile is refused.",
            warnings[3].Detail);
    }

    [Fact]
    public void NoDefaultSelection_only_when_neither_default_row_selects_anything()
    {
        var onlySpecial = TemplateSelectionTable.Of([Template("Mail", KeyAlgorithm.EcdsaP256, 0, Client)]);
        var tiedDefaults = TemplateSelectionTable.Of(
            [Template("A", KeyAlgorithm.EcdsaP256), Template("B", KeyAlgorithm.EcdsaP256)]);
        var oneDefault = TemplateSelectionTable.Of([Template("Both", KeyAlgorithm.EcdsaP256, 0, Server, Client)]);

        Assert.Equal("NoDefaultSelection", Assert.Single(onlySpecial.Warnings()).Warning);
        Assert.Contains("NoDefaultSelection", tiedDefaults.Warnings().Select(warning => warning.Warning));
        Assert.Empty(oneDefault.Warnings());
    }

    [Fact]
    public void A_partial_gap_gets_no_warning()
    {
        var table = TemplateSelectionTable.Of(
            [Template("Web", KeyAlgorithm.EcdsaP256), Template("Mail", KeyAlgorithm.Rsa, 2048, Client)]);

        Assert.Empty(table.Warnings());
    }

    [Fact]
    public void Superseding_moves_only_the_key_range_the_successor_takes()
    {
        CertificateTemplate web2048 = Template("Web2048", KeyAlgorithm.Rsa, 2048);
        CertificateTemplate web3072 = Template("Web3072", KeyAlgorithm.Rsa, 3072).Superseding("Web2048");

        var table = TemplateSelectionTable.Of([web2048, web3072]);

        Assert.Equal("'Web2048'", Cell(table, "no usages or Server Authentication", "RSA of 2048 to 3071 bits").OutcomeText);
        Assert.Equal("'Web3072'", Cell(table, "no usages or Server Authentication", "RSA of at least 3072 bits").OutcomeText);
    }

    [Fact]
    public void A_successor_requiring_a_larger_RSA_key_leaves_the_smaller_column_on_the_Superseded_Template_and_says_so()
    {
        var table = TemplateSelectionTable.Of(
            [Template("Web2048", KeyAlgorithm.Rsa, 2048), Template("Web3072", KeyAlgorithm.Rsa, 3072).Superseding("Web2048")]);

        TemplateSelectionWarning warning = Assert.Single(table.Warnings());

        Assert.Equal("SupersededTemplateStillSelected", warning.Warning);
        Assert.Equal(
            "Superseded Template 'Web2048' is still chosen for a client that names no profile and sends RSA keys of 2048 to 3071 bits " +
            "(rows: no usages or Server Authentication; Server Authentication + Client Authentication), because its successor " +
            "'Web3072' does not accept those keys. Such a client stays on it. Have it generate a key a successor accepts before " +
            "you withdraw the Superseded Template.",
            warning.Detail);
    }

    [Fact]
    public void An_ECDSA_successor_of_an_RSA_template_leaves_every_RSA_cell_on_it_and_one_warning_names_them_all()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("WebRsa", KeyAlgorithm.Rsa, 2048),
            Template("WebRsa3072", KeyAlgorithm.Rsa, 3072, Client),
            Template("WebP256Client", KeyAlgorithm.EcdsaP256, 0, Client).Superseding("WebRsa3072"),
            Template("WebP256", KeyAlgorithm.EcdsaP256).Superseding("WebRsa"),
            Template("WebP384", KeyAlgorithm.EcdsaP384).Superseding("WebRsa"),
        ]);

        IReadOnlyList<TemplateSelectionWarning> warnings = table.Warnings();

        Assert.All(warnings, warning => Assert.Equal("SupersededTemplateStillSelected", warning.Warning));
        Assert.Equal(2, warnings.Count);
        Assert.StartsWith(
            "Superseded Template 'WebRsa' is still chosen for a client that names no profile and sends RSA keys of 2048 to 3071 bits " +
            "or RSA keys of at least 3072 bits (rows: no usages or Server Authentication; Server Authentication + Client Authentication), " +
            "because its successors 'WebP256' and 'WebP384' do not accept those keys.",
            warnings[0].Detail);
        Assert.Contains("Superseded Template 'WebRsa3072' is still chosen", warnings[1].Detail);
        Assert.Contains("sends RSA keys of at least 3072 bits (rows: Client Authentication)", warnings[1].Detail);
        Assert.Contains("its successor 'WebP256Client' does not accept", warnings[1].Detail);
    }

    private const string IkeIntermediate = "1.3.6.1.5.5.8.2.2";

    [Fact]
    public void A_successor_whose_usage_set_serves_neither_default_row_leaves_them_on_the_Superseded_Template_and_says_why()
    {
        // ADR 0062: the successor adds a usage, so it serves only its own row. The default rows
        // stay on the Superseded Template, not refused and not handed to a third template.
        var table = TemplateSelectionTable.Of(
        [
            Template("AcmeWeb", KeyAlgorithm.EcdsaP256),
            Template("AcmeWeb2", KeyAlgorithm.EcdsaP256, 0, Server, IkeIntermediate).Superseding("AcmeWeb"),
            Template("AcmeClientServer", KeyAlgorithm.EcdsaP256, 0, Server, Client),
        ]);

        Assert.Equal("'AcmeWeb'", Cell(table, "no usages or Server Authentication", "ECDSA P-256").OutcomeText);
        Assert.Equal("'AcmeClientServer'", Cell(table, "Server Authentication + Client Authentication", "ECDSA P-256").OutcomeText);

        TemplateSelectionWarning warning = Assert.Single(table.Warnings());

        Assert.Equal("SupersededTemplateStillSelected", warning.Warning);
        Assert.Equal(
            "Superseded Template 'AcmeWeb' is still chosen for a client that names no profile and sends ECDSA P-256 keys " +
            "(rows: no usages or Server Authentication), because its successor 'AcmeWeb2' does not offer the extended key " +
            "usages those rows are served by. Such a client stays on it. Have it ask for a successor's usages, or name the " +
            "successor as its profile, before you withdraw the Superseded Template.",
            warning.Detail);
    }

    [Fact]
    public void One_Superseded_Template_left_behind_for_the_key_in_one_column_and_the_usages_in_another_gets_a_warning_for_each()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("Web", KeyAlgorithm.Rsa, 2048),
            Template("Web3072", KeyAlgorithm.Rsa, 3072, Server, IkeIntermediate).Superseding("Web"),
        ]);

        IReadOnlyList<TemplateSelectionWarning> warnings = table.Warnings();

        Assert.Equal(2, warnings.Count);
        Assert.Contains("sends RSA keys of 2048 to 3071 bits (rows: no usages or Server Authentication; Server Authentication + " +
            "Client Authentication), because its successor 'Web3072' does not accept those keys.", warnings[0].Detail);
        Assert.Contains("sends RSA keys of at least 3072 bits (rows: no usages or Server Authentication; Server Authentication + " +
            "Client Authentication), because its successor 'Web3072' does not offer the extended key usages", warnings[1].Detail);
    }

    [Fact]
    public void A_successor_that_serves_the_request_moves_it_without_a_warning()
    {
        var table = TemplateSelectionTable.Of(
            [Template("Web", KeyAlgorithm.EcdsaP256), Template("WebBoth", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("Web")]);

        Assert.Equal("'WebBoth' (fallback)", Cell(table, "no usages or Server Authentication", "ECDSA P-256").OutcomeText);
        Assert.Empty(table.Warnings());
    }

    [Fact]
    public void A_successor_serving_only_in_the_second_tier_beside_a_third_template_in_the_first_leaves_the_tie_there_is_without_it()
    {
        // #1062: dropping the Superseded Template would hand its clients to the third template,
        // which ties with it in the first tier, so it stays, and the cell is the tie it was before
        // the successor was published.
        var table = TemplateSelectionTable.Of(
        [
            Template("AcmeWebServer", KeyAlgorithm.EcdsaP256),
            Template("AcmeIntranet", KeyAlgorithm.EcdsaP256),
            Template("AcmeWebServer2", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("AcmeWebServer"),
        ]);

        Assert.Equal(
            "refused: ambiguous (AcmeWebServer = AcmeIntranet)",
            Cell(table, "no usages or Server Authentication", "ECDSA P-256").OutcomeText);
        Assert.Equal("'AcmeWebServer2'", Cell(table, "Server Authentication + Client Authentication", "ECDSA P-256").OutcomeText);

        TemplateSelectionWarning warning = Assert.Single(table.Warnings());

        Assert.Equal("TemplateSelectionAmbiguous", warning.Warning);
        Assert.Contains("'AcmeWebServer' and 'AcmeIntranet' tie", warning.Detail);
    }

    [Fact]
    public void A_Superseded_Template_left_in_place_because_its_successor_would_tie_with_a_third_template_says_so_and_how_to_move_it()
    {
        // #1062: without the Superseded Template, its successor and a third template would tie in
        // the second tier, so the successor wins nothing and the Superseded Template stays.
        var table = TemplateSelectionTable.Of(
        [
            Template("AcmeWebServer", KeyAlgorithm.EcdsaP256),
            Template("AcmeWebServer2", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("AcmeWebServer"),
            Template("AcmeClientServer", KeyAlgorithm.EcdsaP256, 0, Server, Client),
        ]);

        Assert.Equal("'AcmeWebServer'", Cell(table, "no usages or Server Authentication", "ECDSA P-256").OutcomeText);

        TemplateSelectionWarning warning = Assert.Single(table.Warnings(), warning => warning.Warning == "SupersededTemplateStillSelected");

        Assert.Equal(
            "Superseded Template 'AcmeWebServer' is still chosen for a client that names no profile and sends ECDSA P-256 keys " +
            "(rows: no usages or Server Authentication), because its successor 'AcmeWebServer2' would not be chosen for them " +
            "without it: 'AcmeWebServer2' and 'AcmeClientServer' would tie, and a third template never takes a Superseded " +
            "Template's clients. Such a client stays on it. Give the successor exactly the extended key usages of " +
            "'AcmeWebServer', or name 'AcmeClientServer' on the successor's Superseded Templates tab too if it is being retired " +
            "as well, before you withdraw the Superseded Template.",
            warning.Detail);
        Assert.Contains(table.Warnings(), warning => warning.Warning == "TemplateSelectionAmbiguous");
    }

    [Fact]
    public void A_Superseded_Template_left_in_place_because_of_two_third_templates_names_both()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("P", KeyAlgorithm.EcdsaP256),
            Template("S", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("P"),
            Template("T", KeyAlgorithm.EcdsaP256, 0, Server, Client),
            Template("U", KeyAlgorithm.EcdsaP256, 0, Server, Client),
        ]);

        TemplateSelectionWarning warning = Assert.Single(table.Warnings(), warning => warning.Warning == "SupersededTemplateStillSelected");

        Assert.Contains(
            "'S' and 'T' and 'U' would tie, and a third template never takes a Superseded Template's clients. Such a client " +
            "stays on it. Give the successor exactly the extended key usages of 'P', or name 'T' and 'U' on the successor's " +
            "Superseded Templates tab too if they are being retired as well, before you withdraw the Superseded Template.",
            warning.Detail);
    }

    [Fact]
    public void A_Superseded_Template_left_in_place_because_a_third_template_would_be_chosen_names_it()
    {
        // The successors name each other, so they drop each other, and without the Superseded
        // Template the third template alone would be chosen in the second tier.
        var table = TemplateSelectionTable.Of(
        [
            Template("P", KeyAlgorithm.EcdsaP256),
            Template("S", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("P", "T"),
            Template("T", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("S"),
            Template("X", KeyAlgorithm.EcdsaP256, 0, Server, Client),
        ]);

        Assert.Equal("'P'", Cell(table, "no usages or Server Authentication", "ECDSA P-256").OutcomeText);

        TemplateSelectionWarning warning = Assert.Single(table.Warnings(), warning => warning.Warning == "SupersededTemplateStillSelected");

        Assert.Contains(
            "because its successor 'S' would not be chosen for them without it: 'X' would be chosen instead, and a third " +
            "template never takes a Superseded Template's clients. Such a client stays on it. Give the successor exactly the " +
            "extended key usages of 'P', or name 'X' on the successor's Superseded Templates tab too if it is being retired as " +
            "well, before you withdraw the Superseded Template.",
            warning.Detail);
    }

    [Fact]
    public void A_Superseded_Template_left_in_place_by_a_different_tie_for_each_key_gets_a_warning_for_each_tie()
    {
        // With RSA keys of 2048 bits, 'AB' and 'Q' would tie without 'P'; with 3072 bits, 'AB'
        // drops out for 'A', and 'A', 'B' and 'Q' would tie. The names run together the same way
        // in both, so the ties are told apart name by name.
        var table = TemplateSelectionTable.Of(
        [
            Template("P", KeyAlgorithm.Rsa, 2048),
            Template("AB", KeyAlgorithm.Rsa, 2048, Server, Client).Superseding("P"),
            Template("A", KeyAlgorithm.Rsa, 3072, Server, Client).Superseding("AB"),
            Template("B", KeyAlgorithm.Rsa, 3072, Server, Client),
            Template("Q", KeyAlgorithm.Rsa, 2048, Server, Client),
        ]);

        Assert.Equal("'P'", Cell(table, "no usages or Server Authentication", "RSA of 2048 to 3071 bits").OutcomeText);
        Assert.Equal("'P'", Cell(table, "no usages or Server Authentication", "RSA of at least 3072 bits").OutcomeText);

        TemplateSelectionWarning[] warnings = [.. table.Warnings().Where(warning => warning.Warning == "SupersededTemplateStillSelected")];

        Assert.Equal(2, warnings.Length);
        Assert.Single(warnings, warning => warning.Detail.Contains("'AB' and 'Q' would tie", StringComparison.Ordinal));
        Assert.Single(warnings, warning => warning.Detail.Contains("'A' and 'B' and 'Q' would tie", StringComparison.Ordinal));
    }

    [Fact]
    public void The_documented_upgrade_to_a_successor_with_Client_Authentication_warns_of_nothing()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("AcmeWebServer", KeyAlgorithm.EcdsaP256),
            Template("AcmeWebServer2", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("AcmeWebServer"),
        ]);

        Assert.Equal("'AcmeWebServer2' (fallback)", Cell(table, "no usages or Server Authentication", "ECDSA P-256").OutcomeText);
        Assert.Empty(table.Warnings());
    }

    [Fact]
    public void A_successor_that_wins_the_cell_itself_beside_a_third_template_warns_of_nothing()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("AcmeWebServer", KeyAlgorithm.EcdsaP256),
            Template("AcmeWebServer2", KeyAlgorithm.EcdsaP256).Superseding("AcmeWebServer"),
            Template("AcmeClientServer", KeyAlgorithm.EcdsaP256, 0, Server, Client),
        ]);

        Assert.Equal("'AcmeWebServer2'", Cell(table, "no usages or Server Authentication", "ECDSA P-256").OutcomeText);
        Assert.Equal("'AcmeClientServer'", Cell(table, "Server Authentication + Client Authentication", "ECDSA P-256").OutcomeText);
        Assert.Empty(table.Warnings());
    }

    [Fact]
    public void Two_successors_that_would_tie_without_the_Superseded_Template_are_both_named_and_told_apart_by_supersession()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("AcmeWebServer", KeyAlgorithm.EcdsaP256),
            Template("AcmeWebServer2", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("AcmeWebServer"),
            Template("AcmeWebServer3", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("AcmeWebServer"),
        ]);

        Assert.Equal("'AcmeWebServer'", Cell(table, "no usages or Server Authentication", "ECDSA P-256").OutcomeText);

        TemplateSelectionWarning warning = Assert.Single(table.Warnings(), warning => warning.Warning == "SupersededTemplateStillSelected");

        Assert.Contains(
            "because its successors 'AcmeWebServer2' and 'AcmeWebServer3' would not be chosen for them without it: " +
            "'AcmeWebServer2' and 'AcmeWebServer3' would tie, and a third template never takes a Superseded Template's clients. " +
            "Such a client stays on it. Name one successor on the other's Superseded Templates tab before you withdraw the " +
            "Superseded Template.",
            warning.Detail);
    }

    [Fact]
    public void A_successor_superseded_in_turn_beside_a_third_template_in_the_first_tier_leaves_the_tie_there_is_without_them()
    {
        // #999, as #1062 decides it: S drops out for T, and C would take P's clients in the first
        // tier, so P stays and ties with C, as without supersession.
        var table = TemplateSelectionTable.Of(
        [
            Template("P", KeyAlgorithm.Rsa, 2048, Server),
            Template("C", KeyAlgorithm.Rsa, 2048, Server),
            Template("S", KeyAlgorithm.Rsa, 2048, Server, Client).Superseding("P"),
            Template("T", KeyAlgorithm.Rsa, 2048, Server, Client).Superseding("S"),
        ]);

        Assert.Equal("refused: ambiguous (P = C)", Cell(table, "no usages or Server Authentication", "RSA of at least 2048 bits").OutcomeText);
        Assert.Equal("'T'", Cell(table, "Server Authentication + Client Authentication", "RSA of at least 2048 bits").OutcomeText);
        Assert.Equal("TemplateSelectionAmbiguous", Assert.Single(table.Warnings()).Warning);
    }

    [Fact]
    public void A_Superseded_Template_whose_chain_would_tie_with_a_third_template_names_only_the_third_template_to_retire()
    {
        // The chain S, T is the successor's; X alone is the third template.
        var table = TemplateSelectionTable.Of(
        [
            Template("P", KeyAlgorithm.Rsa, 2048, Server),
            Template("S", KeyAlgorithm.Rsa, 2048, Server, Client).Superseding("P"),
            Template("T", KeyAlgorithm.Rsa, 2048, Server, Client).Superseding("S"),
            Template("X", KeyAlgorithm.Rsa, 2048, Server, Client),
        ]);

        Assert.Equal("'P'", Cell(table, "no usages or Server Authentication", "RSA of at least 2048 bits").OutcomeText);

        TemplateSelectionWarning warning = Assert.Single(table.Warnings(), warning => warning.Warning == "SupersededTemplateStillSelected");

        Assert.Contains(
            "because its successor 'S' would not be chosen for them without it: 'T' and 'X' would tie, and a third template " +
            "never takes a Superseded Template's clients. Such a client stays on it. Give the successor exactly the extended " +
            "key usages of 'P', or name 'X' on the successor's Superseded Templates tab too if it is being retired as well, " +
            "before you withdraw the Superseded Template.",
            warning.Detail);
    }

    [Fact]
    public void A_chain_that_ends_on_the_chosen_template_warns_of_nothing()
    {
        // The clients move down the chain to its end, which is what supersession is for.
        var table = TemplateSelectionTable.Of(
        [
            Template("P", KeyAlgorithm.Rsa, 2048, Server),
            Template("S", KeyAlgorithm.Rsa, 2048, Server, Client).Superseding("P"),
            Template("T", KeyAlgorithm.Rsa, 2048, Server).Superseding("S"),
        ]);

        Assert.Equal("'T'", Cell(table, "no usages or Server Authentication", "RSA of at least 2048 bits").OutcomeText);
        Assert.Empty(table.Warnings());
    }

    [Fact]
    public void A_third_template_beside_templates_that_name_each_other_ties_with_them_and_the_cycle_is_left_to_its_own_warning()
    {
        // #1062: the third template does not take the cycle's clients; the first row is the tie it
        // is without supersession. The second row stays on AcmeWebServer2, which its own
        // successor names in turn: limitation 5, which the Diagnostic Log reports.
        var table = TemplateSelectionTable.Of(
        [
            Template("AcmeWebServer", KeyAlgorithm.EcdsaP256).Superseding("AcmeWebServer2"),
            Template("AcmeIntranet", KeyAlgorithm.EcdsaP256),
            Template("AcmeWebServer2", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("AcmeWebServer"),
        ]);

        Assert.Equal(
            "refused: ambiguous (AcmeWebServer = AcmeIntranet)",
            Cell(table, "no usages or Server Authentication", "ECDSA P-256").OutcomeText);
        Assert.Equal("'AcmeWebServer2'", Cell(table, "Server Authentication + Client Authentication", "ECDSA P-256").OutcomeText);
        Assert.Equal("TemplateSelectionAmbiguous", Assert.Single(table.Warnings()).Warning);
    }

    [Fact]
    public void A_successor_that_accepts_every_key_of_the_Superseded_Template_leaves_nothing_to_warn_of()
    {
        var table = TemplateSelectionTable.Of(
            [Template("WebOld", KeyAlgorithm.Rsa, 3072), Template("WebNew", KeyAlgorithm.Rsa, 2048, Server, Client).Superseding("WebOld")]);

        Assert.Empty(table.ChosenFor(Template("WebOld", KeyAlgorithm.Rsa, 3072)));
        Assert.Empty(table.Warnings());
    }

    [Fact]
    public void Templates_that_supersede_each_other_and_accept_the_same_key_are_no_migration_left_behind()
    {
        var table = TemplateSelectionTable.Of(
        [
            Template("Web", KeyAlgorithm.EcdsaP256).Superseding("WebBoth"),
            Template("WebBoth", KeyAlgorithm.EcdsaP256, 0, Server, Client).Superseding("Web"),
        ]);

        Assert.Equal("'Web'", Cell(table, "no usages or Server Authentication", "ECDSA P-256").OutcomeText);
        Assert.Empty(table.Warnings());
    }

    [Fact]
    public void Lists_every_cell_a_template_wins_and_none_for_one_that_wins_nothing()
    {
        CertificateTemplate winner = Template("Web", KeyAlgorithm.EcdsaP256).Superseding("Zeta");
        CertificateTemplate loser = Template("Zeta", KeyAlgorithm.EcdsaP256);
        var table = TemplateSelectionTable.Of([winner, Template("Mail", KeyAlgorithm.EcdsaP256, 0, Client), loser]);

        Assert.Equal(["no usages or Server Authentication", "Server Authentication + Client Authentication"], table.ChosenFor(winner).Select(entry => entry.UsageText));
        Assert.Equal("Client Authentication", Assert.Single(table.ChosenFor(Template("Mail", KeyAlgorithm.EcdsaP256, 0, Client))).UsageText);
        Assert.Empty(table.ChosenFor(loser));
    }

    [Fact]
    public void Changes_name_each_cell_that_differs_appeared_or_went_and_nothing_when_none_does()
    {
        var before = TemplateSelectionTable.Of([Template("Old", KeyAlgorithm.EcdsaP256), Template("P384", KeyAlgorithm.EcdsaP384)]);
        var same = TemplateSelectionTable.Of([Template("Old", KeyAlgorithm.EcdsaP256), Template("P384", KeyAlgorithm.EcdsaP384)]);
        var after = TemplateSelectionTable.Of([Template("New", KeyAlgorithm.EcdsaP256), Template("RSA", KeyAlgorithm.Rsa, 2048, Server, Client)]);

        Assert.Empty(same.ChangesFrom(before));

        IReadOnlyList<string> changes = after.ChangesFrom(before);

        Assert.Contains("no usages or Server Authentication with ECDSA P-256 keys: 'Old' -> 'New'", changes);
        Assert.Contains("no usages or Server Authentication with RSA keys of at least 2048 bits: not listed -> 'RSA' (fallback)", changes);
        Assert.Contains("no usages or Server Authentication with ECDSA P-384 keys: 'P384' -> not listed", changes);
    }

    [Fact]
    public void The_fallback_flag_and_a_tie_count_as_changes()
    {
        var server = TemplateSelectionTable.Of([Template("A", KeyAlgorithm.EcdsaP256)]);
        var both = TemplateSelectionTable.Of([Template("A", KeyAlgorithm.EcdsaP256, 0, Server, Client)]);
        var tied = TemplateSelectionTable.Of([Template("A", KeyAlgorithm.EcdsaP256), Template("B", KeyAlgorithm.EcdsaP256)]);

        Assert.Contains("no usages or Server Authentication with ECDSA P-256 keys: 'A' -> 'A' (fallback)", both.ChangesFrom(server));
        Assert.Contains("no usages or Server Authentication with ECDSA P-256 keys: 'A' -> refused: ambiguous (A = B)", tied.ChangesFrom(server));
    }

    [Fact]
    public void A_row_names_its_usages_by_the_names_it_is_given_and_by_the_OID_where_none_is_known()
    {
        ExtendedKeyUsageNames names = new(new Dictionary<string, string> { ["1.3.6.1.4.1.99999.1"] = "Contoso Badge Reader" });
        var table = TemplateSelectionTable.Of(
            [Template("Badge", KeyAlgorithm.EcdsaP256, 0, "1.3.6.1.4.1.99999.1", "1.2.3.4", CodeSigning)],
            names);

        TemplateSelectionEntry cell = Assert.Single(table.Entries, entry => !entry.IsDefault && entry.Key == "ECDSA P-256");

        Assert.Equal("1.2.3.4 + Contoso Badge Reader + Code Signing", cell.UsageText);
        Assert.Equal([null, "Contoso Badge Reader", "Code Signing"], cell.Usages.Select(usage => usage.Name));
    }
}
