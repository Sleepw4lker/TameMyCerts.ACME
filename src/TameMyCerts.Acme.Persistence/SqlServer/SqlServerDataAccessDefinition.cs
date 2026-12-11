namespace TameMyCerts.Acme.Persistence.SqlServer;

/// <summary>
/// What the installer grants the Enrollment Identity on the ACME Server's database: reading and
/// writing the data, and nothing else (ADR 0013, ADR 0029).
/// </summary>
/// <remarks>
/// <para>
/// The database is created and migrated under the installing administrator's credentials, so the
/// identity the ACME Server runs as never needs rights over the schema — and must not hold them.
/// It is the identity behind an HTTP endpoint that anonymous clients reach, and it holds Enroll and,
/// where revocation is switched on, CA officer rights (ADR 0004); adding <c>db_owner</c> to that
/// would make a defect in the protocol surface a defect in the database's structure.
/// </para>
/// <para>
/// Every statement is guarded, because an upgrade runs them again against a machine where the
/// first install already ran them. They are built here, apart from the code that executes them, so
/// that what the installer does to a database is covered (ADR 0010).
/// </para>
/// </remarks>
public static class SqlServerDataAccessDefinition
{
    /// <summary>Reading rows. Nothing in the model is read any other way.</summary>
    public const string ReaderRole = "db_datareader";

    /// <summary>
    /// Writing rows, which includes the retention sweep's deletes. The database's size is measured
    /// from a catalog view that needs nothing beyond the public role.
    /// </summary>
    public const string WriterRole = "db_datawriter";

    /// <summary>
    /// The statement that gives the account a login, to run on <c>master</c> under an administrator
    /// who may create one. A login is server-wide and grants nothing on its own.
    /// </summary>
    /// <param name="account">The Windows account the ACME Server runs as, as <c>DOMAIN\name</c>.</param>
    public static IReadOnlyList<string> CreateLoginStatements(string account)
    {
        string bracketed = SqlServerIdentifier.Bracket(Validated(account));
        string literal = SqlServerIdentifier.Literal(account);

        return
        [
            $"IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = {literal}) " +
            $"CREATE LOGIN {bracketed} FROM WINDOWS;",
        ];
    }

    /// <summary>
    /// The statements that give the account its data access, to run on the ACME Server's own
    /// database under an administrator who may change it.
    /// </summary>
    /// <param name="account">The Windows account the ACME Server runs as, as <c>DOMAIN\name</c>.</param>
    public static IReadOnlyList<string> GrantStatements(string account)
    {
        string bracketed = SqlServerIdentifier.Bracket(Validated(account));
        string literal = SqlServerIdentifier.Literal(account);

        return
        [
            $"IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = {literal}) " +
            $"CREATE USER {bracketed} FOR LOGIN {bracketed};",

            Membership(ReaderRole, bracketed, literal),
            Membership(WriterRole, bracketed, literal),
        ];
    }

    /// <summary>
    /// The statement that takes back what <see cref="GrantStatements"/> gave, to run on the ACME
    /// Server's own database: the account's database user, and with it its membership of both roles.
    /// The server login stays, because it is server-wide and other databases may use it.
    /// </summary>
    /// <param name="account">The Windows account that was granted, as <c>DOMAIN\name</c>.</param>
    public static IReadOnlyList<string> WithdrawStatements(string account)
    {
        string bracketed = SqlServerIdentifier.Bracket(Validated(account));
        string literal = SqlServerIdentifier.Literal(account);

        return
        [
            $"IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = {literal}) DROP USER {bracketed};",
        ];
    }

    /// <summary>Puts the account in one fixed role, unless it is in it already.</summary>
    private static string Membership(string role, string bracketedAccount, string accountLiteral) =>
        "IF NOT EXISTS (SELECT 1 FROM sys.database_role_members AS membership " +
        "INNER JOIN sys.database_principals AS role ON role.principal_id = membership.role_principal_id " +
        "INNER JOIN sys.database_principals AS member ON member.principal_id = membership.member_principal_id " +
        $"WHERE role.name = N'{role}' AND member.name = {accountLiteral}) " +
        $"ALTER ROLE [{role}] ADD MEMBER {bracketedAccount};";

    private static string Validated(string account) =>
        SqlServerIdentifier.Validated(account, "An account name", nameof(account));
}
