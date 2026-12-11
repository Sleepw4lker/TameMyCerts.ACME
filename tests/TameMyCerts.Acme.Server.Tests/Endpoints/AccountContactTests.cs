using System.Net;
using System.Reflection;
using TameMyCerts.Acme.CertificationAuthority;
using TameMyCerts.Acme.DirectoryServices;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Contact addresses are discarded: <c>contact</c> is an unknown member, which RFC 8555 has the
/// server ignore, so newAccount and an Account update accept any value of it, and the account
/// object never carries one.
/// </summary>
public sealed class AccountContactTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    public static TheoryData<string> AnyContactValue => new()
    {
        """["mailto:admin@example.test"]""",
        """["tel:+1-201-555-0123","https://example.test/contact","admin@example.test","mailto:"]""",
        """["mailto:admin@example.test,ops@example.test","mailto:admin@example.test?subject=ACME"]""",
        "[]",
        """[1,null,{"a":["b"]},["c"]]""",
        "\"mailto:admin@example.test\"",
        "42",
        "true",
        "null",
        """{"mailto":"admin@example.test"}""",
        "[" + string.Join(",", Enumerable.Range(1, 11).Select(index => $"\"mailto:admin{index}@example.test\"")) + "]",
    };

    [Theory]
    [MemberData(nameof(AnyContactValue))]
    public async Task A_registration_accepts_any_contact_value_and_the_account_object_has_no_contact(string contact)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse registered = await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            $$"""{"termsOfServiceAgreed":true,"contact":{{contact}}}""");

        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
        Assert.Equal($$"""{"status":"valid","orders":"{{client.AccountUrl}}/orders"}""", registered.Body);
        Assert.DoesNotContain("contact", registered.Body);
    }

    [Theory]
    [MemberData(nameof(AnyContactValue))]
    public async Task An_update_accepts_any_contact_value_and_answers_the_Account_unchanged(string contact)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse updated = await client.PostAsync(
            client.AccountUrl!,
            $$"""{"contact":{{contact}}}""",
            TestContext.Current.CancellationToken);
        AcmeResponse reread = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        Assert.Equal(registered.Body, updated.Body);
        Assert.Equal(registered.Body, reread.Body);
        Assert.DoesNotContain("contact", reread.Body);
    }

    [Fact]
    public async Task A_registered_key_registering_again_gets_its_Account_back_whatever_the_request_carries()
    {
        // RFC 8555 §7.3: an existing Account is returned as it is.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        AcmeResponse registered = await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"contact":["mailto:admin@example.test"]}""");

        client.AccountUrl = null;
        AcmeResponse again = await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"contact":["tel:+1-201-555-0123"]}""");

        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        Assert.Equal(registered.Location, again.Location);
        Assert.Equal(registered.Body, again.Body);
    }

    [Fact]
    public void No_assembly_of_the_ACME_Server_references_a_mail_transport()
    {
        // The ACME Server sends no mail, and that claim is checked here rather than trusted: the
        // compiler references System.Net.Mail only for code that uses it, and a mail library
        // would arrive as a package reference of its own.
        Assembly[] product =
        [
            typeof(Program).Assembly,
            typeof(Account).Assembly,
            typeof(AcmeDbContext).Assembly,
            typeof(ValidationPool).Assembly,
            typeof(LdapActiveDirectoryReader).Assembly,
            typeof(CertificationAuthorityClient).Assembly,
        ];

        IEnumerable<string> mailReferences = product
            .SelectMany(assembly => assembly.GetReferencedAssemblies())
            .Select(reference => reference.Name!)
            .Where(name => name.Contains("Mail", StringComparison.OrdinalIgnoreCase)
                || name.Contains("Smtp", StringComparison.OrdinalIgnoreCase));

        Assert.Empty(mailReferences);
    }
}
