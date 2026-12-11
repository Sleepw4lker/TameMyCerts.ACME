using System.Text.Json;
using System.Text.Json.Nodes;

namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>
/// The settings the installer writes go into the environment overlay beside the shipped defaults,
/// and what is there already survives being written to again — which is what an upgrade does.
/// </summary>
public sealed class SettingsFileTests
{
    [Fact]
    public void Writes_a_setting_into_the_nested_object_the_configuration_binder_reads()
    {
        string json = SettingsFile.Merge("{}", new Dictionary<string, string>
        {
            ["Acme:BaseUrl"] = "https://acme.contoso.com",
            ["Acme:DiagnosticLog:Directory"] = @"D:\Logs\Acme",
        });

        // Each value at the end of its path, and nothing nested one level too deep.
        JsonNode root = JsonNode.Parse(json)!;
        Assert.Equal("https://acme.contoso.com", root["Acme"]!["BaseUrl"]!.GetValue<string>());
        Assert.Equal(@"D:\Logs\Acme", root["Acme"]!["DiagnosticLog"]!["Directory"]!.GetValue<string>());
    }

    [Fact]
    public void Keeps_every_setting_it_was_not_asked_to_write()
    {
        // An upgrade runs this step again. Anything an administrator changed in this file by hand
        // has to still be there afterwards, or the upgrade has quietly reconfigured the deployment.
        string existing = """
            {
              "Acme": {
                "BaseUrl": "https://old.contoso.com",
                "Discovery": { "RefreshInterval": "00:10:00" }
              },
              "Logging": { "LogLevel": { "Default": "Debug" } }
            }
            """;

        string json = SettingsFile.Merge(existing, new Dictionary<string, string>
        {
            ["Acme:BaseUrl"] = "https://acme.contoso.com",
        });

        Assert.Contains("\"BaseUrl\": \"https://acme.contoso.com\"", json);
        Assert.Contains("\"RefreshInterval\": \"00:10:00\"", json);
        Assert.Contains("\"Default\": \"Debug\"", json);
    }

    [Fact]
    public void An_empty_file_becomes_one_holding_just_these_settings()
    {
        // A file that is not there at all is Write's to create; Creating_the_file_states_the_offer...
        // pins the whole document it writes.
        string json = SettingsFile.Merge("   ", new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://a" });

        Assert.Equal("""{"Acme":{"BaseUrl":"https://a"}}""", JsonNode.Parse(json)!.ToJsonString());
    }

    [Fact]
    public void A_value_where_an_object_belongs_is_replaced_so_that_the_installer_can_finish()
    {
        // Somebody wrote Acme as a string. The installer is not the place to argue with it: what it
        // is writing is the statement of these values that counts.
        string json = SettingsFile.Merge(
            """{ "Acme": "nonsense" }""",
            new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://a" });

        Assert.Contains("\"BaseUrl\": \"https://a\"", json);
        Assert.DoesNotContain("nonsense", json);
    }

    [Fact]
    public void A_value_where_an_object_belongs_is_replaced_under_the_spelling_the_file_has_it_in()
    {
        // Configuration keys do not distinguish case, so a second "Acme" beside the file's "acme"
        // would be the same key twice, which the ACME Server refuses.
        string json = SettingsFile.Merge(
            """{ "acme": "nonsense" }""",
            new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://a" });

        JsonObject root = JsonNode.Parse(json)!.AsObject();
        Assert.Equal(["acme"], root.Select(property => property.Key));
        Assert.Equal("https://a", root["acme"]!["BaseUrl"]!.GetValue<string>());
    }

    [Fact]
    public void A_file_that_does_not_hold_a_JSON_object_is_refused_rather_than_discarded()
    {
        InvalidOperationException refusal =
            Assert.Throws<InvalidOperationException>(() => SettingsFile.Merge("[1, 2, 3]", new Dictionary<string, string>()));

        Assert.Equal("The settings file does not hold a JSON object.", refusal.Message);
    }

    private const string Annotated = """
        {
          // Written by the installer; the base URL changed by hand after the move.
          "Acme": {
            "BaseUrl": "https://acme.contoso.com", /* the new name */
            "ConnectionString": "Server=(local);Database=TameMyCertsAcme",
          },
        }
        """;

    [Fact]
    public void Reads_comments_and_trailing_commas_as_the_ACME_Server_does()
    {
        // The configuration provider skips comments and allows a comma after the last member, so an
        // administrator who annotates the overlay has a server that runs. The next upgrade must not
        // be the thing that fails on it.
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, Annotated);

        string json = SettingsFile.Merge(Annotated, new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://b" });

        Assert.Equal("Server=(local);Database=TameMyCertsAcme", SettingsFile.Find(path, "Acme:ConnectionString"));
        Assert.Equal("https://b", JsonNode.Parse(json)!["Acme"]!["BaseUrl"]!.GetValue<string>());
    }

    [Fact]
    public void A_file_that_already_holds_every_value_is_left_untouched_comments_and_all()
    {
        // What an upgrade or a repair given the same connection string again does.
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, Annotated);
        using StringWriter output = new();

        SettingsFile.Write(
            path,
            new Dictionary<string, string>
            {
                ["Acme:BaseUrl"] = "https://acme.contoso.com",
                ["acme:connectionstring"] = "Server=(local);Database=TameMyCertsAcme",
            },
            output);

        Assert.Equal(Annotated, File.ReadAllText(path));
        Assert.Equal(
            $"{path} already holds Acme:BaseUrl, acme:connectionstring; it was left as it was.{Environment.NewLine}",
            output.ToString());
    }

    [Theory]
    [InlineData("""{ "Acme": { "BaseUrl": "https://old.contoso.com" } }""")]
    [InlineData("""{ "Acme": { "BaseUrl": "HTTPS://ACME.CONTOSO.COM" } }""")]
    [InlineData("""{ "Acme": { "BaseUrl": 443 } }""")]
    [InlineData("""{ "Acme": { "BaseUrl": { "Host": "acme.contoso.com" } } }""")]
    [InlineData("""{ "Acme": { } }""")]
    public void A_file_that_holds_anything_else_is_written(string existing)
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, existing);
        using StringWriter output = new();

        SettingsFile.Write(path, new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://acme.contoso.com" }, output);

        Assert.Equal("https://acme.contoso.com", SettingsFile.Find(path, "Acme:BaseUrl"));
        Assert.Equal($"Wrote Acme:BaseUrl to {path}.{Environment.NewLine}", output.ToString());
    }

    [Fact]
    public void A_file_that_holds_only_some_of_the_values_is_written()
    {
        // A repair given a new connection string beside the unchanged base URL: one value held is
        // not every value held.
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, Annotated);
        using StringWriter output = new();

        SettingsFile.Write(
            path,
            new Dictionary<string, string>
            {
                ["Acme:BaseUrl"] = "https://acme.contoso.com",
                ["Acme:ConnectionString"] = "Server=sql;Database=TameMyCertsAcme",
            },
            output);

        Assert.Equal("Server=sql;Database=TameMyCertsAcme", SettingsFile.Find(path, "Acme:ConnectionString"));
        Assert.Equal(
            $"Wrote Acme:BaseUrl, Acme:ConnectionString to {path}.{Environment.NewLine}",
            output.ToString());
    }

    [Fact]
    public void A_file_neither_can_read_is_refused_naming_the_file_the_line_and_the_position()
    {
        // The installer's own error names only the step that failed; this is what says why.
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, "{\n  \"Acme\": {\n    \"BaseUrl\": https://acme.contoso.com\n  }\n}\n");

        InvalidOperationException finding = Assert.Throws<InvalidOperationException>(
            () => SettingsFile.Find(path, "Acme:ConnectionString"));
        InvalidOperationException writing = Assert.Throws<InvalidOperationException>(
            () => SettingsFile.Write(path, new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://a" }, TextWriter.Null));

        Assert.StartsWith($"{path} is not valid JSON at line 3, position 16: ", finding.Message);
        Assert.EndsWith(" Correct it and run the step again.", finding.Message);
        Assert.IsAssignableFrom<JsonException>(finding.InnerException);
        Assert.Equal(finding.Message, writing.Message);
    }

    [Fact]
    public void The_overlay_is_named_for_the_environment_rather_than_being_the_shipped_defaults()
    {
        // appsettings.json is part of the payload, so an upgrade replaces it. This file is not.
        Assert.Equal("appsettings.Production.json", SettingsFile.FileName);
    }

    [Fact]
    public void Writes_the_file_and_reads_back_as_valid_JSON()
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        StringWriter output = new();

        SettingsFile.Write(
            path,
            new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://a", ["Acme:ConnectionString"] = "Server=(local)" },
            output);

        // Parsed strictly: no comment and no comma after the last member, which the configuration
        // provider would forgive but a file the installer writes never needs.
        JsonNode written = JsonNode.Parse(File.ReadAllText(path))!;
        Assert.Equal("https://a", (string?)written["Acme"]!["BaseUrl"]);
        Assert.Equal("Server=(local)", (string?)written["Acme"]!["ConnectionString"]);
        Assert.Equal(
            $"Wrote Acme:BaseUrl, Acme:ConnectionString, Acme:Validation:OfferedChallengeTypes to {path}.{Environment.NewLine}",
            output.ToString());
    }

    [Fact]
    public void Creating_the_file_states_the_offer_of_every_single_use_challenge_type_as_an_array()
    {
        // ADR 0053: which types to offer is each deployment's decision against what its network
        // allows, so the file the installer creates starts out stating it.
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);

        SettingsFile.Write(path, new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://acme.contoso.com" }, TextWriter.Null);

        Assert.Equal(
            """
            {
              "Acme": {
                "BaseUrl": "https://acme.contoso.com",
                "Validation": {
                  "OfferedChallengeTypes": [
                    "dns-01",
                    "http-01",
                    "tls-alpn-01"
                  ]
                }
              }
            }

            """.ReplaceLineEndings(Environment.NewLine),
            File.ReadAllText(path));
    }

    [Theory]
    [InlineData("""{ "Acme": { "BaseUrl": "https://acme.contoso.com", "Validation": { "OfferedChallengeTypes": ["dns-01"] } } }""")]
    [InlineData("""{ "Acme": { "BaseUrl": "https://acme.contoso.com" } }""")]
    public void An_upgrade_or_a_repair_leaves_an_edited_or_deleted_offer_byte_for_byte_as_it_was(string existing)
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, existing);

        SettingsFile.Write(path, new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://acme.contoso.com" }, TextWriter.Null);

        Assert.Equal(existing, File.ReadAllText(path));
    }

    [Theory]
    [InlineData("""{ "Acme": { "BaseUrl": "https://old.contoso.com", "Validation": { "OfferedChallengeTypes": ["dns-01"] } } }""", """["dns-01"]""")]
    [InlineData("""{ "Acme": { "BaseUrl": "https://old.contoso.com" } }""", null)]
    public void A_write_that_changes_a_value_never_writes_the_offer_again(string existing, string? offer)
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, existing);
        using StringWriter output = new();

        SettingsFile.Write(path, new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://acme.contoso.com" }, output);

        JsonNode written = JsonNode.Parse(File.ReadAllText(path))!;
        Assert.Equal("https://acme.contoso.com", (string?)written["Acme"]!["BaseUrl"]);
        Assert.Equal(offer, written["Acme"]!["Validation"]?["OfferedChallengeTypes"]?.ToJsonString());
        Assert.Equal($"Wrote Acme:BaseUrl to {path}.{Environment.NewLine}", output.ToString());
    }

    [Fact]
    public void Writing_twice_leaves_one_file_with_both_settings()
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        StringWriter output = new();

        SettingsFile.Write(path, new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://a" }, output);
        SettingsFile.Write(path, new Dictionary<string, string> { ["Acme:ConnectionString"] = "Server=(local)" }, output);

        string json = File.ReadAllText(path);
        Assert.Contains("\"BaseUrl\": \"https://a\"", json);
        Assert.Contains("\"ConnectionString\": \"Server=(local)\"", json);
    }

    [Fact]
    public void Finds_the_value_a_file_holds_for_a_configuration_path()
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, """{ "Acme": { "ConnectionString": "Server=(local)" } }""");

        Assert.Equal("Server=(local)", SettingsFile.Find(path, "Acme:ConnectionString"));
    }

    [Fact]
    public void Finds_nothing_in_a_file_that_is_not_there()
    {
        using TemporaryDirectory directory = new();

        Assert.Null(SettingsFile.Find(Path.Combine(directory.Path, SettingsFile.FileName), "Acme:ConnectionString"));
    }

    [Theory]
    [InlineData("""{ "Acme": { "BaseUrl": "https://a" } }""")]
    [InlineData("""{ "Acme": "not an object" }""")]
    [InlineData("""{ "Acme": { "ConnectionString": "" } }""")]
    [InlineData("""{ "Acme": { "ConnectionString": 42 } }""")]
    public void Finds_nothing_where_the_path_or_a_value_is_missing_or_is_not_text(string json)
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, json);

        Assert.Null(SettingsFile.Find(path, "Acme:ConnectionString"));
    }

    [Fact]
    public void Replaces_a_setting_an_administrator_spelled_in_another_case_rather_than_writing_it_twice()
    {
        // Configuration keys are case-insensitive, so "acme": { "baseUrl" } is the setting the ACME
        // Server reads as Acme:BaseUrl. Written again beside it in the installer's spelling, the
        // configuration's JSON provider refuses the file ("A duplicate key 'Acme:BaseUrl' was
        // found.") and the ACME Server no longer starts.
        string json = SettingsFile.Merge(
            """{ "acme": { "baseUrl": "https://old.contoso.com", "connectionString": "Server=(local)" } }""",
            new Dictionary<string, string> { ["Acme:BaseUrl"] = "https://acme.contoso.com" });

        using var written = JsonDocument.Parse(json);
        JsonProperty section = Assert.Single(written.RootElement.EnumerateObject());
        Assert.Equal("acme", section.Name, ignoreCase: true);
        JsonProperty[] settings = [.. section.Value.EnumerateObject()];
        Assert.Equal(2, settings.Length);
        Assert.Equal(
            "https://acme.contoso.com",
            Assert.Single(settings, setting => string.Equals(setting.Name, "BaseUrl", StringComparison.OrdinalIgnoreCase)).Value.GetString());
    }

    [Fact]
    public void Finds_a_value_whose_sections_an_administrator_spelled_in_another_case()
    {
        // The ACME Server reads this connection string; an upgrade that cannot find it asks for one
        // on the command line and fails.
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, """{ "ACME": { "connectionstring": "Server=(local)" } }""");

        Assert.Equal("Server=(local)", SettingsFile.Find(path, "Acme:ConnectionString"));
    }

    [Fact]
    public void Reads_and_writes_through_a_section_an_administrator_spelled_two_ways()
    {
        // The configuration provider serves this file: two spellings of a section are one section,
        // and only a setting written twice is refused. So the installer has to accept it as well.
        string existing = """{ "Acme": { "BaseUrl": "https://old.contoso.com" }, "acme": { "ConnectionString": "Server=(local)" } }""";
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, existing);

        string json = SettingsFile.Merge(existing, new Dictionary<string, string>
        {
            ["Acme:BaseUrl"] = "https://acme.contoso.com",
            ["Acme:ConnectionString"] = "Server=db",
        });

        Assert.Equal("Server=(local)", SettingsFile.Find(path, "Acme:ConnectionString"));
        using var written = JsonDocument.Parse(json);
        Assert.Equal("https://acme.contoso.com", written.RootElement.GetProperty("Acme").GetProperty("BaseUrl").GetString());
        Assert.Equal("Server=db", written.RootElement.GetProperty("acme").GetProperty("ConnectionString").GetString());
        Assert.Equal(2, written.RootElement.EnumerateObject().Count());
    }

    [Fact]
    public void A_file_that_sets_one_setting_in_two_spellings_is_refused_naming_both()
    {
        // The ACME Server refuses this file too ("A duplicate key was found"). Which of the two the
        // administrator meant is not the installer's to guess; it says where both are.
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        string existing = """{ "Acme": { "ConnectionString": "Server=a" }, "ACME": { "connectionstring": "Server=b" } }""";
        File.WriteAllText(path, existing);

        InvalidOperationException merging = Assert.Throws<InvalidOperationException>(
            () => SettingsFile.Merge(existing, new Dictionary<string, string> { ["Acme:ConnectionString"] = "Server=c" }));
        InvalidOperationException finding = Assert.Throws<InvalidOperationException>(
            () => SettingsFile.Find(path, "Acme:ConnectionString"));

        Assert.Equal(
            "The settings file sets Acme:ConnectionString more than once, as Acme:ConnectionString and ACME:connectionstring. "
            + "Configuration keys do not distinguish case, so the ACME Server refuses this file too; keep one of them.",
            merging.Message);
        Assert.Equal(merging.Message, finding.Message);
    }
}
