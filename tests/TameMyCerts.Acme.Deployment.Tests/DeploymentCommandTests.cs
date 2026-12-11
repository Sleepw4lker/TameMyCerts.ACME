namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>
/// How the deployment tool reads its command line. Strictly, because a misspelled option that was
/// ignored would leave a step looking as though it had done what was asked.
/// </summary>
public sealed class DeploymentCommandTests
{
    [Fact]
    public void Reads_a_verb_and_its_options()
    {
        var command = DeploymentCommand.Parse(
            ["grant-data-access", "--connection-string", "Server=(local);Database=Acme", "--account", @"CONTOSO\ACME01$"]);

        Assert.Equal("grant-data-access", command.Verb);
        Assert.Equal("Server=(local);Database=Acme", command.Required("--connection-string"));
        Assert.Equal(@"CONTOSO\ACME01$", command.Required("--account"));
    }

    [Fact]
    public void Reads_a_verb_with_no_options_at_all()
    {
        Assert.Equal("provision-database", DeploymentCommand.Parse(["provision-database"]).Verb);
    }

    [Fact]
    public void An_empty_command_line_asks_for_a_verb()
    {
        Assert.Equal("A verb is required.", Refusal([]));
    }

    [Fact]
    public void A_token_that_is_not_an_option_is_refused_rather_than_guessed_at()
    {
        Assert.Equal(
            "'oops' is not an option: options are written --name value.",
            Refusal(["provision-database", "oops", "--account", "x"]));
    }

    [Fact]
    public void An_option_with_no_value_is_refused()
    {
        Assert.Equal("--account was given without a value.", Refusal(["grant-data-access", "--account"]));
    }

    [Fact]
    public void The_same_option_twice_is_refused_rather_than_one_of_them_winning_silently()
    {
        // Which one won would decide who gets access to the database. Nobody should have to know.
        Assert.Equal(
            "--account was given more than once.",
            Refusal(["grant-data-access", "--account", "a", "--account", "b"]));
    }

    [Fact]
    public void A_required_option_that_is_absent_names_the_verb_that_needed_it()
    {
        var command = DeploymentCommand.Parse(["provision-database"]);

        DeploymentUsageException refusal =
            Assert.Throws<DeploymentUsageException>(() => command.Required("--connection-string"));

        Assert.Equal("provision-database needs --connection-string.", refusal.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void An_option_given_as_nothing_counts_as_absent(string value)
    {
        // An installer property nobody filled in arrives as an empty string, not as a missing
        // option, and a connection string of spaces is not one.
        var command = DeploymentCommand.Parse(["provision-database", "--connection-string", value]);

        Assert.Throws<DeploymentUsageException>(() => command.Required("--connection-string"));
        Assert.Equal("fallback", command.Optional("--connection-string", "fallback"));
    }

    [Fact]
    public void An_optional_option_that_was_given_is_used()
    {
        var command = DeploymentCommand.Parse(["write-settings", "--base-url", "https://acme.contoso.com"]);

        Assert.Equal("https://acme.contoso.com", command.Optional("--base-url", "fallback"));
        Assert.Equal("fallback", command.Optional("--log-directory", "fallback"));
    }

    [Theory]
    [InlineData(@"D:\Logs", @"D:\Logs")]
    [InlineData(@"D:\Logs\", @"D:\Logs")]
    [InlineData(@"D:\Logs\.", @"D:\Logs")]
    [InlineData(@"D:\Logs\\.", @"D:\Logs")]
    [InlineData(@"D:\Logs\TameMyCerts\..\Acme", @"D:\Logs\Acme")]
    [InlineData(@"D:/Logs/", @"D:\Logs")]
    [InlineData(@"D:\", @"D:\")]
    [InlineData(@"D:\.", @"D:\")]
    [InlineData(@"D:\\.", @"D:\")]
    public void A_path_is_read_in_full_and_without_a_trailing_separator_except_at_a_root(string given, string read)
    {
        // An installer property that names a directory conventionally ends in a backslash, and the
        // installer passes each one as "[PROPERTY]\." so that it cannot escape the closing quote.
        // All of these are one directory, and the tool uses and writes it in one form.
        foreach (string option in (string[])["--path", "--settings", "--log-directory"])
        {
            Assert.Equal(read, DeploymentCommand.Parse(["write-settings", option, given]).Required(option));
        }
    }

    [Fact]
    public void An_option_that_is_not_a_path_is_read_as_given()
    {
        var command = DeploymentCommand.Parse(["grant-data-access", "--account", @"CONTOSO\acme$\"]);

        Assert.Equal(@"CONTOSO\acme$\", command.Required("--account"));
    }

    [Fact]
    public void A_path_option_given_as_nothing_still_counts_as_absent()
    {
        var command = DeploymentCommand.Parse(["write-settings", "--log-directory", ""]);

        Assert.Equal("fallback", command.Optional("--log-directory", "fallback"));
    }

    private static string Refusal(string[] arguments) =>
        Assert.Throws<DeploymentUsageException>(() => DeploymentCommand.Parse(arguments)).Message;
}
