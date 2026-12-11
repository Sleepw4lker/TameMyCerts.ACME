using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Tests.Directory;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// Which Certificate Template a CSR is submitted under: the Profile the Order named, with only the key checked, or when it named none the one
/// that accepts the key and offers exactly the extended key usages the CSR asks for (server authentication when it asks for none, with the tiers of ADR 0050), and a refusal rather than a guess when that is
/// more than one (ADR 0050).
/// </summary>
public sealed class CertificateTemplateSelectionTests
{
    private const string ServerAuthentication = TestTemplates.ServerAuthentication;
    private const string ClientAuthentication = TestTemplates.ClientAuthentication;

    private static CertificateSigningRequest Request(AsymmetricAlgorithm key, params string[] extendedKeyUsages)
    {
        CertificateRequest request = key switch
        {
            ECDsa ecdsa => new CertificateRequest(new X500DistinguishedName(string.Empty), ecdsa, HashAlgorithmName.SHA256),
            RSA rsa => new CertificateRequest(new X500DistinguishedName(string.Empty), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            _ => throw new ArgumentOutOfRangeException(nameof(key)),
        };

        if (extendedKeyUsages.Length > 0)
        {
            OidCollection usages = [];

            foreach (string usage in extendedKeyUsages)
            {
                usages.Add(new Oid(usage));
            }

            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, critical: false));
        }

        return CertificateSigningRequest.Parse(request.CreateSigningRequest(), new FakeKeyAlgorithmSupport()).Request!;
    }

    private static CertificateTemplate Rsa(string name, int minimum = 2048, params string[] usages) =>
        TestTemplates.Servable(name, 1, KeyAlgorithm.Rsa, minimum, usages);

    private static CertificateTemplate Ecdsa(string name, params string[] usages) =>
        TestTemplates.Servable(name, 1, KeyAlgorithm.EcdsaP256, 0, usages);

    [Fact]
    public void Chooses_the_one_template_that_accepts_the_key()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateTemplateSelectionResult result = CertificateTemplateSelection.Select(
            [Rsa("AcmeWebServerRsa"), Ecdsa("AcmeWebServer")],
            Request(key));

        Assert.Equal(CertificateTemplateSelectionOutcome.Selected, result.Outcome);
        Assert.Equal("AcmeWebServer", result.Template!.Name);
        Assert.Empty(result.Detail);
    }

    [Fact]
    public void An_RSA_key_must_reach_the_template_s_minimum_size()
    {
        using var key = RSA.Create(2048);

        CertificateTemplateSelectionResult result = CertificateTemplateSelection.Select([Rsa("Strict", minimum: 3072)], Request(key));

        Assert.Equal(CertificateTemplateSelectionOutcome.KeyNotAccepted, result.Outcome);
        Assert.Equal(
            "The CSR's key is RSA 2048, which profile 'Strict' does not accept. Accepted: RSA of at least 3072 bits.",
            result.Detail);
    }

    [Fact]
    public void A_key_no_candidate_accepts_is_refused_naming_every_shape_that_would_have_been()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        CertificateTemplateSelectionResult result = CertificateTemplateSelection.Select(
            [Rsa("A"), Rsa("B"), Ecdsa("C")],
            Request(key));

        Assert.Equal(CertificateTemplateSelectionOutcome.KeyNotAccepted, result.Outcome);
        Assert.Equal(
            "The CSR's key is ECDSA P-384, which none of the profiles offered accepts. Accepted: RSA of at least " +
            "2048 bits, ECDSA P-256.",
            result.Detail);
    }

    private const string CodeSigning = "1.3.6.1.5.5.7.3.3";
    private const string AnyPurpose = "2.5.29.37.0";

    private static readonly Dictionary<string, string> s_aliases = new(StringComparer.Ordinal)
    {
        ["SA"] = ServerAuthentication,
        ["CA"] = ClientAuthentication,
        ["CS"] = CodeSigning,
        ["EP"] = "1.3.6.1.5.5.7.3.4",
        ["IK"] = "1.3.6.1.5.5.8.2.2",
        ["AP"] = AnyPurpose,
    };

    private static string[] Usages(string aliases) =>
        aliases.Length is 0 ? [] : [.. aliases.Split(',').Select(alias => s_aliases[alias])];

    /// <summary>
    /// Candidates written as <c>Name[:rsa]=USAGE,USAGE[&gt;Superseded]</c>, joined by semicolons: an
    /// ECDSA P-256 template unless <c>:rsa</c> says otherwise, with the usages by their short names
    /// (SA server authentication, CA client authentication, CS code signing, EP secure email, IK IP
    /// security IKE intermediate, AP any purpose) and optionally the name of the template it
    /// supersedes.
    /// </summary>
    private static CertificateTemplate[] Candidates(string described) =>
    [
        .. described.Split(';').Select(entry =>
        {
            string[] superseding = entry.Split('>');
            string[] named = superseding[0].Split('=');
            string[] nameAndKey = named[0].Split(':');
            string[] usages = Usages(named[1]);

            CertificateTemplate template = nameAndKey.Length > 1 ? Rsa(nameAndKey[0], 2048, usages) : Ecdsa(nameAndKey[0], usages);

            return superseding.Length > 1 ? template.Superseding(superseding[1]) : template;
        }),
    ];

    private static CertificateTemplateSelectionResult Select(string requested, string keyKind, string candidates)
    {
        using AsymmetricAlgorithm key = keyKind is "rsa" ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);

        return CertificateTemplateSelection.Select(Candidates(candidates), Request(key, Usages(requested)));
    }

    [Theory]
    // No usages is taken as server authentication: tier 1 an exact server authentication template, tier 2 server and client.
    [InlineData("", "ec", "Web=SA", "Web")]
    [InlineData("", "ec", "WebClient=SA,CA", "WebClient")]
    [InlineData("", "ec", "Web=SA;WebClient=SA,CA", "Web")]
    [InlineData("", "ec", "WebClient=SA,CA;Web=SA", "Web")]
    [InlineData("", "ec", "Signing=CS", "NoMatchingTemplate")]
    [InlineData("", "ec", "Signing=CS;Web=SA", "Web")]
    [InlineData("SA", "ec", "Web=SA;WebClient=SA,CA", "Web")]
    [InlineData("SA", "ec", "WebClient=SA,CA", "WebClient")]
    // Only means exactly that set, never at least that set.
    [InlineData("", "ec", "WebMail=SA,EP", "NoMatchingTemplate")]
    [InlineData("SA", "ec", "Any=AP", "NoMatchingTemplate")]
    // Server and client authentication: tier 1 exactly both, fallback to server authentication only.
    [InlineData("SA,CA", "ec", "WebClient=SA,CA", "WebClient")]
    [InlineData("SA,CA", "ec", "Web=SA", "Web")]
    [InlineData("SA,CA", "ec", "Web=SA;WebClient=SA,CA", "WebClient")]
    [InlineData("SA,CA", "ec", "WebClient=SA,CA;Web=SA", "WebClient")]
    [InlineData("SA,CA", "ec", "Client=CA", "NoMatchingTemplate")]
    // Any other set matches only the same set, whatever the order it is written in.
    [InlineData("CS", "ec", "Signing=CS;Web=SA", "Signing")]
    [InlineData("CS", "ec", "Web=SA;WebClient=SA,CA", "NoMatchingTemplate")]
    [InlineData("CA", "ec", "WebClient=SA,CA", "NoMatchingTemplate")]
    [InlineData("CA", "ec", "Client=CA", "Client")]
    [InlineData("CA,CS", "ec", "Mixed=CS,CA", "Mixed")]
    [InlineData("CS,CA", "ec", "Mixed=CA,CS", "Mixed")]
    [InlineData("CA,CS", "ec", "Mixed=CA,CS,SA", "NoMatchingTemplate")]
    [InlineData("AP", "ec", "Any=AP", "Any")]
    // The first tier with a match decides; the key filter runs before the tiers.
    [InlineData("", "rsa", "Web=SA;WebClient:rsa=SA,CA", "WebClient")]
    [InlineData("", "rsa", "Web=SA", "KeyNotAccepted")]
    [InlineData("SA,CA", "rsa", "Web:rsa=SA;WebClient=SA,CA", "Web")]
    // Supersession runs before the tiers: the successor takes the clients of the template it retires.
    [InlineData("", "ec", "Old=SA;New=SA,CA>Old", "New")]
    [InlineData("SA", "ec", "Old=SA;New=SA,CA>Old", "New")]
    [InlineData("SA,CA", "ec", "Old=SA,CA;New=SA>Old", "New")]
    [InlineData("", "ec", "Old=SA;New=SA>Old", "New")]
    // Several matches in the deciding tier are never chosen between.
    [InlineData("", "ec", "A=SA;B=SA", "Ambiguous")]
    [InlineData("", "ec", "A=SA;B=SA;C=SA,CA", "Ambiguous")]
    [InlineData("SA,CA", "ec", "A=SA,CA;B=CA,SA", "Ambiguous")]
    [InlineData("SA,CA", "ec", "A=SA;B=SA", "Ambiguous")]
    [InlineData("CS", "ec", "A=CS;B=CS", "Ambiguous")]
    public void A_CSR_is_matched_to_the_template_offering_exactly_what_it_asks_for(
        string requested,
        string keyKind,
        string candidates,
        string expected)
    {
        CertificateTemplateSelectionResult result = Select(requested, keyKind, candidates);

        string actual = result.Outcome is CertificateTemplateSelectionOutcome.Selected ? result.Template!.Name : result.Outcome.ToString();

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void A_CSR_asking_for_no_usage_that_no_template_serves_is_refused_saying_it_is_taken_as_server_authentication()
    {
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "Signing=CS");

        Assert.Equal(CertificateTemplateSelectionOutcome.NoMatchingTemplate, result.Outcome);
        Assert.Null(result.Template);
        Assert.Equal(
            "The CSR asks for no extended key usage, which is taken as Server Authentication. No profile offers exactly " +
            "Server Authentication, or Server and Client Authentication. Ask your PKI administrators which profile to use.",
            result.Detail);
    }

    [Fact]
    public void A_CSR_asking_for_server_authentication_is_refused_naming_what_it_asked()
    {
        CertificateTemplateSelectionResult result = Select("SA", "ec", "Signing=CS");

        Assert.Equal(CertificateTemplateSelectionOutcome.NoMatchingTemplate, result.Outcome);
        Assert.Equal(
            $"The CSR asks for extended key usage {ServerAuthentication}. No profile offers exactly Server " +
            "Authentication, or Server and Client Authentication. Ask your PKI administrators which profile to use.",
            result.Detail);
    }

    [Fact]
    public void A_CSR_asking_for_server_and_client_authentication_is_refused_naming_what_it_asked()
    {
        CertificateTemplateSelectionResult result = Select("CA,SA", "ec", "Signing=CS");

        Assert.Equal(CertificateTemplateSelectionOutcome.NoMatchingTemplate, result.Outcome);
        Assert.Equal(
            $"The CSR asks for extended key usage {ServerAuthentication}, {ClientAuthentication}. No profile offers " +
            "exactly Server and Client Authentication, or Server Authentication. Ask your PKI administrators which profile to use.",
            result.Detail);
    }

    [Fact]
    public void A_CSR_asking_for_any_other_set_is_refused_naming_it_and_the_administrators_who_can_provide_one()
    {
        CertificateTemplateSelectionResult result = Select("CS,CA", "ec", "Web=SA");

        Assert.Equal(CertificateTemplateSelectionOutcome.NoMatchingTemplate, result.Outcome);
        Assert.Equal(
            $"The CSR asks for extended key usage {ClientAuthentication}, {CodeSigning}. No profile offers exactly " +
            "these. Ask your PKI administrators for one, or have the client stop asking for these usages.",
            result.Detail);
    }

    [Fact]
    public void Candidates_matching_in_the_deciding_tier_are_ambiguous_naming_both_and_the_first_tier_only()
    {
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "A=SA;B=SA;C=SA,CA");

        Assert.Equal(CertificateTemplateSelectionOutcome.Ambiguous, result.Outcome);
        Assert.Null(result.Template);
        Assert.Equal(
            "More than one profile fits this CSR: 'A', 'B'. Ask your PKI administrators to resolve it. Until then, name one of them as the profile when placing the Order, which ties the client to it.",
            result.Detail);
    }

    [Fact]
    public void A_Superseded_Template_whose_successor_ties_with_a_third_template_is_named_among_the_ambiguous()
    {
        // #1062: B does not win the request, so Old does not drop out, and the tie is the one
        // without supersession.
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "Old=SA;A=SA;B=SA>Old");

        Assert.Equal(CertificateTemplateSelectionOutcome.Ambiguous, result.Outcome);
        Assert.Equal(
            "More than one profile fits this CSR: 'Old', 'A', 'B'. Ask your PKI administrators to resolve it. Until then, name one of them as the profile when placing the Order, which ties the client to it.",
            result.Detail);
    }

    [Theory]
    [InlineData("", "Signing=CS")]
    [InlineData("SA", "Signing=CS")]
    [InlineData("CS", "Web=SA")]
    [InlineData("SA,CA", "Web=SA")]
    [InlineData("CA", "Any=AP")]
    public void A_named_profile_only_has_its_key_checked_and_issues_whatever_the_CSR_asks_for(string requested, string candidate)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateTemplateSelectionResult result = CertificateTemplateSelection.Select(
            Candidates(candidate),
            Request(key, Usages(requested)),
            profileNamed: true);

        Assert.Equal(CertificateTemplateSelectionOutcome.Selected, result.Outcome);
        Assert.Equal(candidate.Split('=')[0], result.Template!.Name);
    }

    [Fact]
    public void A_named_profile_whose_key_the_CSR_does_not_have_is_refused_for_the_key()
    {
        using var key = RSA.Create(2048);

        CertificateTemplateSelectionResult result = CertificateTemplateSelection.Select(
            Candidates("Web=SA"),
            Request(key),
            profileNamed: true);

        Assert.Equal(CertificateTemplateSelectionOutcome.KeyNotAccepted, result.Outcome);
    }

    [Fact]
    public void A_template_another_candidate_supersedes_drops_out_and_the_successor_is_chosen()
    {
        // The administrator published a successor next to the template it replaces (ADR 0062).
        // That is a declaration, not a guess: clients naming no profile move onto the successor.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateTemplateSelectionResult result = CertificateTemplateSelection.Select(
            [Ecdsa("AcmeWebServer"), Ecdsa("AcmeWebServer2").Superseding("acmewebserver")],
            Request(key));

        Assert.Equal(CertificateTemplateSelectionOutcome.Selected, result.Outcome);
        Assert.Equal("AcmeWebServer2", result.Template!.Name);
    }

    [Fact]
    public void Supersedence_settles_only_what_it_names_and_the_rest_is_still_refused_naming_every_template_that_ties()
    {
        // #1062: the successor does not win the request, so the Superseded Template stays in the tie.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateTemplateSelectionResult result = CertificateTemplateSelection.Select(
            [Ecdsa("AcmeWebServer"), Ecdsa("AcmeWebServer2").Superseding("AcmeWebServer"), Ecdsa("AcmeIntranet")],
            Request(key));

        Assert.Equal(CertificateTemplateSelectionOutcome.Ambiguous, result.Outcome);
        Assert.Equal(
            "More than one profile fits this CSR: 'AcmeWebServer', 'AcmeWebServer2', 'AcmeIntranet'. Ask your PKI administrators to resolve it. Until then, " +
            "name one of them as the profile when placing the Order, which ties the client to it.",
            result.Detail);
    }

    [Fact]
    public void Templates_that_supersede_each_other_settle_nothing_and_are_refused_by_name()
    {
        // A misconfiguration with no successor in it: both are named, as without supersedence.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateTemplateSelectionResult result = CertificateTemplateSelection.Select(
            [Ecdsa("AcmeWebServer").Superseding("AcmeWebServer2"), Ecdsa("AcmeWebServer2").Superseding("AcmeWebServer")],
            Request(key));

        Assert.Equal(CertificateTemplateSelectionOutcome.Ambiguous, result.Outcome);
        Assert.Equal(
            "More than one profile fits this CSR: 'AcmeWebServer', 'AcmeWebServer2'. Ask your PKI administrators to resolve it. Until then, " +
            "name one of them as the profile when placing the Order, which ties the client to it.",
            result.Detail);
    }

    [Fact]
    public void A_successor_offering_a_usage_set_outside_the_request_s_tiers_leaves_the_request_on_the_Superseded_Template()
    {
        // ADR 0062, the strand: the successor adds a usage, so it fits neither tier of a request
        // for Server Authentication. Dropping the predecessor would refuse every such client.
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "AcmeWeb=SA;AcmeWeb2=SA,IK>AcmeWeb");

        Assert.Equal(CertificateTemplateSelectionOutcome.Selected, result.Outcome);
        Assert.Equal("AcmeWeb", result.Template!.Name);
        Assert.False(result.Fallback);
    }

    [Fact]
    public void A_successor_offering_a_usage_set_outside_the_request_s_tiers_does_not_divert_the_request_to_a_third_template()
    {
        // ADR 0062, the silent diversion: with the predecessor dropped, the tier-2 fallback would
        // pick a template the administrator never named as the successor.
        CertificateTemplateSelectionResult result = Select(
            string.Empty, "ec", "AcmeWeb=SA;AcmeWeb2=SA,IK>AcmeWeb;AcmeClientServer=SA,CA");

        Assert.Equal(CertificateTemplateSelectionOutcome.Selected, result.Outcome);
        Assert.Equal("AcmeWeb", result.Template!.Name);
        Assert.False(result.Fallback);
    }

    [Fact]
    public void The_same_successor_takes_the_requests_its_own_usage_set_serves()
    {
        CertificateTemplateSelectionResult result = Select("SA,IK", "ec", "AcmeWeb=SA;AcmeWeb2=SA,IK>AcmeWeb");

        Assert.Equal("AcmeWeb2", result.Template!.Name);
    }

    [Theory]
    // Server and Client Authentication superseding Server Authentication is tier 2 of a request for Server Authentication.
    [InlineData("", "Web=SA;WebBoth=SA,CA>Web", "WebBoth")]
    [InlineData("SA", "Web=SA;WebBoth=SA,CA>Web", "WebBoth")]
    [InlineData("SA,CA", "Web=SA;WebBoth=SA,CA>Web", "WebBoth")]
    // And the other way round.
    [InlineData("SA,CA", "WebBoth=SA,CA;Web=SA>WebBoth", "Web")]
    [InlineData("", "WebBoth=SA,CA;Web=SA>WebBoth", "Web")]
    public void A_successor_offering_the_other_default_set_still_takes_over(string requested, string candidates, string expected)
    {
        CertificateTemplateSelectionResult result = Select(requested, "ec", candidates);

        Assert.Equal(CertificateTemplateSelectionOutcome.Selected, result.Outcome);
        Assert.Equal(expected, result.Template!.Name);
    }

    [Fact]
    public void A_chain_of_successors_that_all_serve_the_request_ends_on_the_last()
    {
        // Each drops the one it names; only direct naming counts, which here reaches the end.
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "A=SA;B=SA>A;C=SA>B");

        Assert.Equal("C", result.Template!.Name);
    }

    [Fact]
    public void Templates_that_supersede_each_other_settle_nothing_even_when_only_one_serves_the_request()
    {
        // The one that does not serve a request for Server Authentication drops nothing; the one
        // that does drops it, as it would without the cycle.
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "Web=SA>Web2;Web2=SA,IK>Web");

        Assert.Equal("Web", result.Template!.Name);
    }

    [Fact]
    public void Templates_that_supersede_each_other_beside_a_third_template_that_serves_the_request_tie_with_it()
    {
        // #1062: a third template never takes a Superseded Template's clients, so the cycle stays
        // and all three tie, as they would without it.
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "A=SA>B;B=SA>A;C=SA");

        Assert.Equal(CertificateTemplateSelectionOutcome.Ambiguous, result.Outcome);
        Assert.Equal(["A", "B", "C"], result.TiedTemplates);
    }

    [Fact]
    public void A_template_that_serves_nothing_does_not_turn_a_cycle_s_choice_into_a_refusal()
    {
        // Each drops the other, and the template left offers none of the request's tiers, so the
        // cycle stays and the tiers choose among all three: A, as they would without C.
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "A=SA>B;B=SA,CA>A;C=CA");

        Assert.Equal(CertificateTemplateSelectionOutcome.Selected, result.Outcome);
        Assert.Equal("A", result.Template!.Name);
        Assert.False(result.Fallback);
    }

    [Fact]
    public void A_template_that_serves_nothing_beside_a_tied_cycle_leaves_the_refusal_ambiguous()
    {
        // The refusal names the real cause, the tie between the cycle's members, and not a
        // missing profile.
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "A=SA>B;B=SA>A;C=CA");

        Assert.Equal(CertificateTemplateSelectionOutcome.Ambiguous, result.Outcome);
        Assert.Equal(["A", "B"], result.TiedTemplates);
    }

    [Fact]
    public void The_choice_reports_each_template_supersession_dropped_and_the_successors_that_dropped_it()
    {
        // #999: the selection table reads its warnings from this, so they follow the choice.
        CertificateTemplateSelectionResult result = Select(string.Empty, "rsa", "P:rsa=SA;C:rsa=CS;S:rsa=SA,CA>P;T:rsa=SA,CA>S");

        Assert.Equal("T", result.Template!.Name);
        Assert.False(result.Supersession.Stayed);
        Assert.Empty(result.Supersession.Instead);
        Assert.Equal(
            ["P by S", "S by T"],
            result.Supersession.Superseded.Select(candidate => $"{candidate.Template.Name} by {string.Join(", ", candidate.Successors.Select(successor => successor.Name))}"));
    }

    [Fact]
    public void The_choice_reports_templates_that_name_each_other_as_superseded_and_staying()
    {
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "A=SA>B;B=SA,CA>A;C=CA");

        Assert.Equal("A", result.Template!.Name);
        Assert.True(result.Supersession.Stayed);
        Assert.Equal(["A", "B"], result.Supersession.Superseded.Select(candidate => candidate.Template.Name));
        Assert.Empty(result.Supersession.Instead);
    }

    [Fact]
    public void The_choice_reports_a_Superseded_Template_that_stays_and_what_would_have_been_chosen_without_it()
    {
        // #1062: what the selection table's warning names as the reason the successor does not win.
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "P=SA;S=SA,CA>P;T=SA,CA");

        Assert.Equal("P", result.Template!.Name);
        Assert.True(result.Supersession.Stayed);
        Assert.Equal(["S", "T"], result.Supersession.Instead);
        Assert.Equal(["S"], result.Supersession.SuccessorsOf(result.Template).Select(successor => successor.Name));
    }

    [Fact]
    public void A_request_nothing_supersedes_for_reports_no_supersession()
    {
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "A=SA;B=SA,CA");

        Assert.Same(Supersession.None, result.Supersession);
        Assert.False(result.Supersession.Stayed);
        Assert.Empty(result.Supersession.Instead);
    }

    [Theory]
    // The Superseded Template offers nothing the request is served by.
    [InlineData("", "P=CS;S=SA,CA>P;T=SA", "T")]
    // The Superseded Template offers only a tier after the one a third template wins in.
    [InlineData("", "P=SA,CA;S=SA,CA>P;T=SA", "T")]
    public void A_Superseded_Template_that_would_not_have_been_chosen_does_not_stay_when_a_third_template_wins(
        string requested,
        string candidates,
        string expected)
    {
        CertificateTemplateSelectionResult result = Select(requested, "ec", candidates);

        Assert.Equal(expected, Outcome(result));
        Assert.Equal(["P"], result.Supersession.Superseded.Select(candidate => candidate.Template.Name));
        Assert.False(result.Supersession.Stayed);
        Assert.Empty(result.Supersession.Instead);
    }

    [Fact]
    public void The_chain_of_a_template_is_every_successor_reached_by_successors_dropping_out_in_turn()
    {
        CertificateTemplateSelectionResult result = Select(string.Empty, "ec", "A=SA;B=SA,CA>A;C=SA>B;D=SA,CA>C;E=CS>A");

        Assert.Equal("D", result.Template!.Name);
        Assert.Equal(["B", "C", "D"], result.Supersession.ChainOf(result.Supersession.Superseded[0].Template).Select(template => template.Name));
        Assert.Empty(result.Supersession.ChainOf(result.Template));
    }

    /// <summary>The same candidates with every Superseded Templates list removed.</summary>
    private static string WithoutSupersession(string candidates) =>
        string.Join(';', candidates.Split(';').Select(entry => entry.Split('>')[0]));

    private static string Outcome(CertificateTemplateSelectionResult result) => result.Outcome switch
    {
        CertificateTemplateSelectionOutcome.Selected => result.Template!.Name,
        CertificateTemplateSelectionOutcome.Ambiguous => $"Ambiguous:{string.Join(',', result.TiedTemplates)}",
        _ => result.Outcome.ToString(),
    };

    [Theory]
    // The successor serves only in the second tier, and a third template sits in the first beside the Superseded Template.
    [InlineData("", "P=SA;T=SA;S=SA,CA>P", "Ambiguous:P,T")]
    [InlineData("SA,CA", "P=SA,CA;T=SA,CA;S=SA>P", "Ambiguous:P,T")]
    // The successor ties with a third template in its own tier, below the Superseded Template's.
    [InlineData("", "P=SA;S=SA,CA>P;T=SA,CA", "P")]
    [InlineData("SA,CA", "P=SA,CA;S=SA>P;T=SA", "P")]
    // The successor ties with a third template in the Superseded Template's own tier.
    [InlineData("", "P=SA;S=SA>P;T=SA", "Ambiguous:P,S,T")]
    // Two successors tie with each other: neither wins.
    [InlineData("", "P=SA;S=SA,CA>P;Q=SA,CA>P", "P")]
    // A chain whose last member ties with a third template.
    [InlineData("", "A=SA;B=SA,CA>A;C=SA,CA>B;T=SA,CA", "A")]
    // A chain whose successor drops out in turn, and a third template in the first tier.
    [InlineData("", "P=SA;C=SA;S=SA,CA>P;T=SA,CA>S", "Ambiguous:P,C")]
    // Templates that supersede each other beside a third template that serves the request.
    [InlineData("", "A=SA>B;B=SA>A;C=SA", "Ambiguous:A,B,C")]
    [InlineData("", "A=SA>B;B=SA,CA>A;C=SA,CA", "A")]
    public void A_Superseded_Template_whose_successors_would_not_win_the_request_stays_and_the_request_resolves_as_without_supersession(
        string requested,
        string candidates,
        string expected)
    {
        // #1062: dropping the Superseded Template would hand its clients to a third template, or to
        // a refusal, rather than to a member of its chain.
        CertificateTemplateSelectionResult result = Select(requested, "ec", candidates);
        CertificateTemplateSelectionResult without = Select(requested, "ec", WithoutSupersession(candidates));

        Assert.Equal(expected, Outcome(result));
        Assert.Equal(Outcome(without), Outcome(result));
        Assert.Equal(without.Fallback, result.Fallback);
    }

    [Theory]
    // The successor in the Superseded Template's own tier.
    [InlineData("", "P=SA;S=SA>P", "S")]
    [InlineData("SA,CA", "P=SA,CA;S=SA,CA>P", "S")]
    // The successor in the second tier, with no third template in the first.
    [InlineData("", "P=SA;S=SA,CA>P", "S")]
    [InlineData("SA,CA", "P=SA,CA;S=SA>P", "S")]
    // The successor in the first tier, the Superseded Template in the second.
    [InlineData("", "P=SA,CA;S=SA>P", "S")]
    // A third template in a tier after the successor's does not compete.
    [InlineData("", "P=SA;S=SA>P;T=SA,CA", "S")]
    [InlineData("SA,CA", "P=SA;S=SA,CA>P;T=SA", "S")]
    // A third template offering nothing the request is served by does not compete.
    [InlineData("", "P=SA;S=SA,CA>P;T=CS", "S")]
    // A third template in the Superseded Template's own tier, after the one the successor wins.
    [InlineData("", "P=SA,CA;S=SA>P;T=SA,CA", "S")]
    public void A_successor_wins_the_request_in_any_tier_when_no_third_template_would_take_it(string requested, string candidates, string expected)
    {
        CertificateTemplateSelectionResult result = Select(requested, "ec", candidates);

        Assert.Equal(expected, Outcome(result));
        Assert.Equal(["S"], result.Supersession.SuccessorsOf(result.Supersession.Superseded[0].Template).Select(successor => successor.Name));
        Assert.False(result.Supersession.Stayed);
    }

    [Theory]
    // Each drops the one it names, down to the last.
    [InlineData("", "A=SA;B=SA>A;C=SA>B", "C")]
    // The chain ends in the second tier, with no third template in the first.
    [InlineData("", "A=SA;B=SA>A;C=SA,CA>B", "C")]
    // The middle member serves only in the second tier, the last in the first.
    [InlineData("", "A=SA;B=SA,CA>A;C=SA>B;T=SA,CA", "C")]
    // A third template beside the chain, in a tier after the one the chain ends in.
    [InlineData("", "A=SA;B=SA>A;C=SA>B;T=SA,CA", "C")]
    public void A_chain_of_successors_takes_the_request_when_it_lands_on_a_member_of_the_chain(string requested, string candidates, string expected)
    {
        CertificateTemplateSelectionResult result = Select(requested, "ec", candidates);

        Assert.Equal(expected, Outcome(result));
        Assert.False(result.Supersession.Stayed);
    }

    [Fact]
    public void A_named_profile_reports_no_supersession()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        CertificateTemplateSelectionResult result = CertificateTemplateSelection.Select([Ecdsa("AcmeWebServer")], Request(key), profileNamed: true);

        Assert.Same(Supersession.None, result.Supersession);
    }

    [Fact]
    public void A_template_naming_itself_supersedes_nothing()
    {
        Assert.False(Ecdsa("AcmeWebServer").Superseding("ACMEWEBSERVER").Supersedes(TestOids.For("AcmeWebServer")));
    }
}
