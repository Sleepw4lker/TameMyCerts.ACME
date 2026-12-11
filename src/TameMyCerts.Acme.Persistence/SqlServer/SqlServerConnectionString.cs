using Microsoft.Data.SqlClient;

namespace TameMyCerts.Acme.Persistence.SqlServer;

/// <summary>
/// Decides whether a connection string may be the one the ACME Server keeps: it has to authenticate
/// with integrated security, never with a SQL Server login or an Authentication keyword (ADR 0035).
/// Completes the one it connects with: the command timeout and the pool size it is sized for, where
/// the string sets neither (ADR 0119).
/// </summary>
/// <remarks>
/// The ACME Server connects as its Enrollment Identity, and that Windows login is the one the
/// installer grants data access and nothing more (ADR 0029). A SQL login in the connection string
/// would connect instead, with whatever rights it has, and its password would be stored in plain text
/// in the settings file. The rule is one piece of code because two places apply it: the deployment
/// tool before it writes the settings file, and the ACME Server before it starts. The installer
/// refuses the common spellings earlier, with a launch condition that cannot parse.
/// </remarks>
public static class SqlServerConnectionString
{
    /// <summary>
    /// The command timeout, in seconds, when the connection string sets none: short enough that a
    /// request blocked behind a lock is answered 503 with <c>Retry-After</c> before an ACME client's
    /// own HTTP timeout gives up on it, long enough for the longest statement the ACME Server runs, a
    /// retention batch, many times over (ADR 0119).
    /// </summary>
    public const int DefaultCommandTimeoutSeconds = 15;

    /// <summary>
    /// The most connections each ACME Server keeps to the database when the connection string sets no
    /// limit: SqlClient's own default, chosen rather than inherited. A blocked request holds its
    /// connection, and once the pool is spent the next request waits the connect timeout for one and is
    /// answered 503: more connections would not relieve blocking, only queue more sessions behind it.
    /// </summary>
    public const int DefaultMaxPoolSize = 100;

    /// <summary>
    /// The connection string with <see cref="DefaultCommandTimeoutSeconds"/> and
    /// <see cref="DefaultMaxPoolSize"/> where it sets no <c>Command Timeout</c> or <c>Max Pool
    /// Size</c>; what it sets is kept.
    /// </summary>
    public static string WithDefaults(string connectionString)
    {
        SqlConnectionStringBuilder builder = new(connectionString);

        if (!builder.ShouldSerialize("Command Timeout"))
        {
            builder.CommandTimeout = DefaultCommandTimeoutSeconds;
        }

        if (!builder.ShouldSerialize("Max Pool Size"))
        {
            builder.MaxPoolSize = DefaultMaxPoolSize;
        }

        return builder.ConnectionString;
    }

    /// <summary>Why the connection string cannot be kept, or <see langword="null"/> when it can.</summary>
    /// <param name="connectionString">The connection string as configured.</param>
    /// <returns>A sentence for the administrator, naming what to change; never a value from the string.</returns>
    public static string? Refusal(string connectionString)
    {
        ArgumentNullException.ThrowIfNull(connectionString);

        SqlConnectionStringBuilder builder;

        try
        {
            builder = new SqlConnectionStringBuilder(connectionString);
        }
        catch (ArgumentException)
        {
            // The parser's own message is not passed on: it can quote part of the string.
            return "The connection string is not one SQL Server can read: check its keywords and the " +
                   "separators between them.";
        }

        if (builder.UserID.Length > 0 || builder.Password.Length > 0)
        {
            return "The connection string carries a SQL Server login (User ID or Password). The ACME Server " +
                   "connects with integrated security, as its Enrollment Identity, which is the login the " +
                   "installer grants data access: remove User ID and Password and set Integrated Security=true.";
        }

        if (builder.Authentication != SqlAuthenticationMethod.NotSpecified)
        {
            return "The connection string sets the Authentication keyword. The ACME Server connects with " +
                   "integrated security, as its Enrollment Identity, and takes no other authentication " +
                   "method, neither a SQL Server login nor Microsoft Entra ID: remove Authentication and " +
                   "set Integrated Security=true.";
        }

        return null;
    }
}
