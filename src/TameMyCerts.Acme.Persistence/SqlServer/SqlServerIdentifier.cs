namespace TameMyCerts.Acme.Persistence.SqlServer;

/// <summary>
/// Puts a name the installer was given into a statement: bracketed where SQL Server wants an
/// identifier, quoted where it wants a string.
/// </summary>
/// <remarks>
/// Database names and Windows account names both arrive from the installer's command line, and
/// both go into statements no parameter can carry — <c>CREATE DATABASE</c> and <c>CREATE LOGIN</c>
/// take identifiers, not values. Quoting is therefore the whole defence, and it is one piece of
/// code rather than one per statement.
/// </remarks>
internal static class SqlServerIdentifier
{
    /// <summary>The longest a name can be: <c>sysname</c> is 128 characters.</summary>
    private const int MaximumLength = 128;

    /// <summary>The name, refused if SQL Server could not carry it.</summary>
    /// <param name="value">The name as given.</param>
    /// <param name="description">What it is, for the message: "a database name", "an account name".</param>
    /// <param name="parameterName">The caller's parameter, for the exception.</param>
    public static string Validated(string value, string description, string parameterName)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > MaximumLength || value.Any(char.IsControl))
        {
            throw new ArgumentException(
                $"{description} is between one and {MaximumLength} characters with no control characters.",
                parameterName);
        }

        return value;
    }

    /// <summary>The name as an identifier: <c>[name]</c>, with a closing bracket in it doubled.</summary>
    public static string Bracket(string value) =>
        "[" + value.Replace("]", "]]", StringComparison.Ordinal) + "]";

    /// <summary>The name as a Unicode string literal: <c>N'name'</c>, with a quote in it doubled.</summary>
    public static string Literal(string value) =>
        "N'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
}
